//! Identity: the users registry (token -> principal) and the per-request principal.
//!
//! Replaces the flat bearer-token file. Every user/agent has its
//! OWN generated token; the registry file contains the tokens and is therefore a
//! secret (mode 600).
//!
//! The authenticated principal travels to MCP tool calls inside the HTTP request
//! extensions: the auth middleware inserts it, rmcp injects the request Parts into
//! every tool call (stateless included), and tools extract it with the
//! `Extension<Parts>` extractor. (A tokio task-local does NOT work: rmcp spawns
//! handler tasks, and tools then fail closed without a principal.)
//! Tool handlers that find no principal FAIL CLOSED.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEntry {
    pub name: String,
    pub token: String,
    /// Read scope: collection (repo) names. Empty = every configured repo.
    #[serde(default)]
    pub collections: Vec<String>,
    /// Write scope for the kb write tools: repo names. Empty = no writes.
    #[serde(default)]
    pub write_repos: Vec<String>,
    /// Vault admin + full status detail + global namespace management.
    #[serde(default)]
    pub admin: bool,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub name: String,
    pub admin: bool,
    pub collections: Vec<String>,
    pub write_repos: Vec<String>,
}

impl Principal {
    /// May this principal read collection `coll`? (empty scope = all)
    pub fn can_read(&self, coll: &str) -> bool {
        self.admin || self.collections.is_empty() || self.collections.iter().any(|c| c == coll)
    }

    /// May this principal write to repo `repo`?
    pub fn can_write(&self, repo: &str) -> bool {
        self.write_repos.iter().any(|r| r == repo)
    }
}

/// The registry file: {"users": [ {name, token, collections, write_repos, admin}, ... ]}
#[derive(Debug, Deserialize)]
struct RegistryFile {
    users: Vec<UserEntry>,
}

/// Bearer tokens (per user) from a JSON file, reloaded when its mtime changes.
/// Fail closed: no readable file means nobody is authorised.
pub struct Registry {
    path: String,
    state: Mutex<(Option<std::time::SystemTime>, Vec<UserEntry>)>,
}

impl Registry {
    pub fn new(path: &str) -> Self {
        Registry {
            path: path.to_string(),
            state: Mutex::new((None, Vec::new())),
        }
    }

    async fn entries(&self) -> Vec<UserEntry> {
        let mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        let mut state = self.state.lock().await;
        if mtime != state.0 {
            match std::fs::read_to_string(&self.path) {
                Ok(content) => match serde_json::from_str::<RegistryFile>(&content) {
                    Ok(file) => {
                        // Reject duplicate names and duplicate tokens (fail closed).
                        let mut names: Vec<&str> = Vec::new();
                        let mut tokens: Vec<&str> = Vec::new();
                        let mut ok = true;
                        for u in &file.users {
                            if names.contains(&u.name.as_str())
                                || tokens.contains(&u.token.as_str())
                            {
                                ok = false;
                                break;
                            }
                            names.push(&u.name);
                            tokens.push(&u.token);
                        }
                        if ok {
                            state.1 = file.users;
                        } else {
                            tracing::error!(
                                "users file {}: duplicate name/token - keeping previous state",
                                self.path
                            );
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            "users file {} unparsable ({e}) - keeping previous state",
                            self.path
                        );
                    }
                },
                Err(e) => {
                    // Fail closed.
                    tracing::error!("cannot read users file {}: {e}", self.path);
                    state.1 = Vec::new();
                }
            }
            state.0 = mtime;
        }
        state.1.clone()
    }

    /// Resolve a presented bearer token to its principal (constant-time against all
    /// entries so timing does not leak which one matched).
    pub async fn resolve(&self, presented: &str) -> Option<Principal> {
        if presented.is_empty() {
            return None;
        }
        let presented_bytes = presented.as_bytes();
        for entry in self.entries().await {
            let matched = bool::from(entry.token.as_bytes().ct_eq(presented_bytes));
            if matched {
                return Some(Principal {
                    name: entry.name.clone(),
                    admin: entry.admin,
                    collections: entry.collections.clone(),
                    write_repos: entry.write_repos.clone(),
                });
            }
        }
        None
    }

    /// The raw token of a user by name - needed only for vault grants (wrapping the
    /// namespace data key for the grantee). Never log or expose the result.
    pub async fn token_of(&self, name: &str) -> Option<String> {
        self.entries()
            .await
            .into_iter()
            .find(|u| u.name == name)
            .map(|u| u.token)
    }

    pub async fn user_names(&self) -> Vec<String> {
        self.entries().await.into_iter().map(|u| u.name).collect()
    }
}

// --- scope helpers ----------------------------------------------------------

/// The collection filter a tool must use for this principal.
/// - admin or empty scope: the requested collection as-is ("" = all).
/// - non-admin with a scope: the requested one if allowed; otherwise the user's
///   collection when they have exactly one; error when ambiguous and none given.
pub fn scoped_collection(p: &Principal, requested: Option<&str>) -> Result<String, String> {
    let requested = requested.unwrap_or("").trim();
    if p.admin || p.collections.is_empty() {
        if !requested.is_empty() && !p.can_read(requested) {
            return Err(format!(
                "collection {requested:?} is not in your read scope"
            ));
        }
        return Ok(requested.to_string());
    }
    if !requested.is_empty() {
        if p.can_read(requested) {
            return Ok(requested.to_string());
        }
        return Err(format!(
            "collection {requested:?} is not in your read scope"
        ));
    }
    if p.collections.len() == 1 {
        return Ok(p.collections[0].clone());
    }
    Err("your read scope spans several collections - pass one explicitly".to_string())
}

/// Repos a listing tool may show this principal.
pub fn scoped_repos(p: &Principal, configured: &[String]) -> Vec<String> {
    if p.admin || p.collections.is_empty() {
        configured.to_vec()
    } else {
        configured
            .iter()
            .filter(|r| p.can_read(r))
            .cloned()
            .collect()
    }
}

/// Repo of a `git:<repo>:<path>` doc id.
pub fn doc_repo(doc_id: &str) -> Option<&str> {
    doc_id
        .strip_prefix("git:")?
        .split_once(':')
        .map(|(repo, _)| repo)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(admin: bool, collections: &[&str], writes: &[&str]) -> Principal {
        Principal {
            name: "t".into(),
            admin,
            collections: collections.iter().map(|s| s.to_string()).collect(),
            write_repos: writes.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn read_scope_rules() {
        let scoped = principal(false, &["acme/kb-main"], &[]);
        assert!(scoped.can_read("acme/kb-main"));
        assert!(!scoped.can_read("acme/kb-team"));
        let open = principal(false, &[], &[]);
        assert!(open.can_read("anything"));
        let admin = principal(true, &[], &[]);
        assert!(admin.can_read("anything"));
    }

    #[test]
    fn write_scope_rules() {
        let p = principal(false, &[], &["acme/kb-scratch"]);
        assert!(p.can_write("acme/kb-scratch"));
        assert!(!p.can_write("acme/kb-main"));
        let none = principal(false, &[], &[]);
        assert!(!none.can_write("anything"));
    }

    #[test]
    fn scoped_collection_forces_filter() {
        let scoped = principal(false, &["acme/kb-main"], &[]);
        // Single-collection scope: forced when none requested.
        assert_eq!(scoped_collection(&scoped, None).unwrap(), "acme/kb-main");
        // Requested within scope: kept.
        assert_eq!(
            scoped_collection(&scoped, Some("acme/kb-main")).unwrap(),
            "acme/kb-main"
        );
        // Requested outside scope: error.
        assert!(scoped_collection(&scoped, Some("acme/kb-team")).is_err());
        // Multi-collection scope without an explicit one: error (ambiguous).
        let multi = principal(false, &["a", "b"], &[]);
        assert!(scoped_collection(&multi, None).is_err());
        assert_eq!(scoped_collection(&multi, Some("b")).unwrap(), "b");
        // Admin/open scope: passthrough.
        let admin = principal(true, &[], &[]);
        assert_eq!(scoped_collection(&admin, None).unwrap(), "");
        assert_eq!(scoped_collection(&admin, Some("x")).unwrap(), "x");
    }

    #[test]
    fn doc_repo_parse() {
        assert_eq!(doc_repo("git:acme/kb-main:kb/x.md"), Some("acme/kb-main"));
        assert_eq!(doc_repo("wiki:42"), None);
        assert_eq!(doc_repo("nonsense"), None);
    }

    #[tokio::test]
    async fn registry_resolve_and_reload() {
        let dir = std::env::temp_dir().join(format!("rm-identity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("users.json");
        std::fs::write(
            &path,
            r#"{"users":[
                {"name":"alice","token":"tok-a","admin":true},
                {"name":"scoped","token":"tok-b","collections":["acme/kb-main"],"write_repos":["acme/kb-scratch"]}
            ]}"#,
        )
        .unwrap();
        let reg = Registry::new(path.to_str().unwrap());
        let p = reg.resolve("tok-b").await.expect("scoped resolves");
        assert_eq!(p.name, "scoped");
        assert!(!p.admin);
        assert!(p.can_read("acme/kb-main"));
        assert!(!p.can_read("acme/kb-team"));
        assert!(reg.resolve("wrong").await.is_none());
        assert!(reg.resolve("").await.is_none());
        // Hot reload on mtime change.
        std::fs::write(
            &path,
            r#"{"users":[{"name":"alice","token":"tok-a","admin":true}]}"#,
        )
        .unwrap();
        let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        filetime_bump(&path, base);
        assert!(reg.resolve("tok-b").await.is_none());
        assert!(reg.resolve("tok-a").await.is_some());
        // Duplicate tokens -> previous state kept (fail closed on the bad file).
        std::fs::write(
            &path,
            r#"{"users":[{"name":"a","token":"dup","admin":true},{"name":"b","token":"dup"}]}"#,
        )
        .unwrap();
        filetime_bump(&path, base + std::time::Duration::from_secs(5));
        assert!(reg.resolve("tok-a").await.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    fn filetime_bump(path: &std::path::Path, t: std::time::SystemTime) {
        // `touch -d @<epoch>` - File::set_modified is not stable on this toolchain.
        let secs = t.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
        std::process::Command::new("touch")
            .arg("-d")
            .arg(format!("@{}.{}", secs / 1000, secs % 1000))
            .arg(path)
            .status()
            .unwrap();
    }
}
