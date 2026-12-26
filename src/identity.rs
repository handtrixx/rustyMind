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

use crate::modules::{self, Module};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserEntry {
    pub name: String,
    /// Legacy single key. New entries may use `keys` instead.
    #[serde(default)]
    pub token: String,
    /// Additional keys belonging to the same user. Every key resolves to this entry.
    #[serde(default)]
    pub keys: Vec<String>,
    /// Optional HTTP/MCP root path, for example `/mcp/alice`. Empty keeps legacy routing.
    #[serde(default)]
    pub root_url: String,
    /// Read scope: collection (repo) names. Empty = every configured repo.
    #[serde(default)]
    pub collections: Vec<String>,
    /// Write scope for the kb write tools: repo names. Empty = no writes.
    #[serde(default)]
    pub write_repos: Vec<String>,
    /// Full read scope and admin tools.
    #[serde(default)]
    pub admin: bool,
    /// Modules this user may use (see `modules.rs`). Empty = every enabled module.
    #[serde(default)]
    pub modules: Vec<String>,
    /// `dist` bundles this user may sync (see `dist.rs`). Empty = every configured bundle.
    #[serde(default)]
    pub bundles: Vec<String>,
    /// OIDC identities allowed to sign in as this user: `sub:<subject>` or `email:<address>`.
    #[serde(default)]
    pub oidc: Vec<String>,
    /// An operator may use the admin module's operational tools (never as an admin: no full
    /// read scope). With `ADMIN_REQUIRE_SESSION` it can change things only
    /// while an administrator has granted it a time-boxed elevation.
    #[serde(default)]
    pub operator: bool,
    /// The host this token belongs to (a name such as `laptop`): it picks the host note that
    /// `rules_get` appends to the shared rules and the default host of the host-note tools.
    /// Empty = not bound to a host. The binding picks defaults only; it does not restrict which
    /// host notes a token may read or write.
    #[serde(default)]
    pub host: String,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub name: String,
    pub admin: bool,
    pub collections: Vec<String>,
    pub write_repos: Vec<String>,
    /// Empty = every enabled module.
    pub modules: Vec<Module>,
    /// Empty = every configured `dist` bundle.
    pub bundles: Vec<String>,
    pub operator: bool,
    pub host: String,
    /// Optional HTTP/MCP root path assigned to this user.
    pub root_url: String,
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

    /// May this principal sync bundle `name`? (empty list = all bundles)
    pub fn may_use_bundle(&self, name: &str) -> bool {
        self.bundles.is_empty() || self.bundles.iter().any(|b| b == name)
    }

    /// May this principal use `module` (user allow-list and the admin requirement)?
    pub fn may_use(&self, module: Module) -> bool {
        // The removed vault module is a disabled legacy value, never a usable module.
        if module == Module::Vault {
            return false;
        }
        // The admin module is open to operators as well; the mirrors stay admin-only.
        let allowed = if module == Module::Admin {
            self.admin || self.operator
        } else {
            !module.requires_admin() || self.admin
        };
        if !allowed {
            return false;
        }
        self.modules.is_empty() || self.modules.contains(&module)
    }
}

fn principal_of_entry(entry: &UserEntry) -> Principal {
    Principal {
        name: entry.name.clone(),
        admin: entry.admin,
        collections: entry.collections.clone(),
        write_repos: entry.write_repos.clone(),
        modules: modules::parse_list(&entry.modules).unwrap_or_default(),
        bundles: entry.bundles.clone(),
        operator: entry.operator,
        host: entry.host.clone(),
        root_url: entry.root_url.clone(),
    }
}

/// A registry entry without its token (for listings): the token fingerprint is the
/// first 8 hex characters of its SHA-256, enough to tell tokens apart, useless to use.
#[derive(Debug, Clone, Serialize)]
pub struct UserView {
    pub name: String,
    pub admin: bool,
    pub collections: Vec<String>,
    pub write_repos: Vec<String>,
    pub modules: Vec<String>,
    pub bundles: Vec<String>,
    pub oidc: Vec<String>,
    pub operator: bool,
    pub host: String,
    pub root_url: String,
    pub token_fp: String,
    /// Fingerprints of every accepted key, never the keys themselves.
    pub key_fps: Vec<String>,
}

/// Fields to create or change. `None` leaves an existing value alone (a new user gets
/// the empty default).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UserSpec {
    pub name: String,
    #[serde(default)]
    pub admin: Option<bool>,
    #[serde(default)]
    pub collections: Option<Vec<String>>,
    #[serde(default)]
    pub write_repos: Option<Vec<String>>,
    #[serde(default)]
    pub modules: Option<Vec<String>>,
    #[serde(default)]
    pub bundles: Option<Vec<String>>,
    #[serde(default)]
    pub oidc: Option<Vec<String>>,
    #[serde(default)]
    pub operator: Option<bool>,
    #[serde(default)]
    pub host: Option<String>,
    /// Optional HTTP/MCP root path. Empty clears a previously assigned root.
    #[serde(default)]
    pub root_url: Option<String>,
}

/// A host name: letters, digits, `.`, `_`, `-` (it names a file under `hosts/`), at most 64.
pub fn valid_host_name(h: &str) -> bool {
    h.len() <= 64
        && !h.starts_with('.')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn token_fingerprint(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .take(4)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A fresh 256-bit token as 64 hex characters.
pub fn generate_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// User names: 1-64 of letters, digits, `.`, `_`, `-` (they appear in logs and audit rows,
/// so no separators or control characters).
pub fn valid_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Root URLs are absolute, simple HTTP paths without query/fragment or traversal.
/// Empty is reserved for legacy users and is handled separately.
pub fn valid_root_url(root: &str) -> bool {
    if root.is_empty() || root.len() > 256 || !root.starts_with('/') || root.ends_with('/') {
        return false;
    }
    root[1..].split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    })
}

/// Two roots overlap when either is the other or a descendant of it. Such routes
/// cannot provide independent user isolation: the parent root also matches the child.
pub(crate) fn root_urls_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}

impl UserEntry {
    /// All accepted keys: the legacy token first, then any additional keys.
    fn accepted_keys(&self) -> Vec<&str> {
        let legacy = (!self.token.is_empty()).then_some(self.token.as_str());
        legacy
            .into_iter()
            .chain(self.keys.iter().map(String::as_str))
            .collect()
    }

    fn primary_key(&self) -> &str {
        if self.token.is_empty() {
            self.keys.first().map(String::as_str).unwrap_or("")
        } else {
            self.token.as_str()
        }
    }
}

/// Validate the complete registry before loading or persisting it. In particular,
/// updates must not be able to create duplicate roots or keys that a reload would reject.
fn validate_registry_entries(users: &[UserEntry]) -> Result<(), String> {
    let mut names: Vec<&str> = Vec::new();
    let mut keys: Vec<&str> = Vec::new();
    let mut roots: Vec<&str> = Vec::new();
    for user in users {
        if !valid_user_name(&user.name) {
            return Err(format!("invalid user name {:?}", user.name));
        }
        if names.contains(&user.name.as_str()) {
            return Err(format!("duplicate user name {:?}", user.name));
        }
        if !user.root_url.is_empty() {
            if !valid_root_url(&user.root_url) {
                return Err(format!("invalid root URL {:?}", user.root_url));
            }
            if roots
                .iter()
                .any(|existing| root_urls_overlap(&user.root_url, existing))
            {
                return Err(format!("duplicate or nested root URL {:?}", user.root_url));
            }
            roots.push(user.root_url.as_str());
        }
        for key in user.accepted_keys() {
            if key.is_empty() {
                return Err(format!("user {:?} has an empty key", user.name));
            }
            if keys.contains(&key) {
                return Err(format!("duplicate key for user {:?}", user.name));
            }
            keys.push(key);
        }
        names.push(user.name.as_str());
    }
    for user in users {
        modules::parse_list(&user.modules)?;
    }
    Ok(())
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
                    Ok(file) => match validate_registry_entries(&file.users) {
                        Ok(()) => state.1 = file.users,
                        Err(e) => tracing::error!(
                            "users file {}: {e} - keeping previous state",
                            self.path
                        ),
                    },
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

    // --- administration (the admin module) -----------------------------------

    /// Can the registry file be written? A read-only mount (the safe default of the
    /// quickstart) answers false, and every mutation then fails with a clear message.
    pub fn writable(&self) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .is_ok()
    }

    pub async fn list_users(&self) -> Vec<UserView> {
        self.entries()
            .await
            .into_iter()
            .map(|u| {
                let key_fps = u
                    .accepted_keys()
                    .into_iter()
                    .map(token_fingerprint)
                    .collect();
                let token_fp = token_fingerprint(u.primary_key());
                UserView {
                    token_fp,
                    key_fps,
                    name: u.name,
                    admin: u.admin,
                    collections: u.collections,
                    write_repos: u.write_repos,
                    modules: u.modules,
                    bundles: u.bundles,
                    oidc: u.oidc,
                    operator: u.operator,
                    host: u.host,
                    root_url: u.root_url,
                }
            })
            .collect()
    }

    /// Replace the file content IN PLACE (one write, same inode, so a single-file bind
    /// mount keeps following it) and update the in-memory state under the same lock the
    /// readers take.
    fn persist(
        &self,
        state: &mut (Option<std::time::SystemTime>, Vec<UserEntry>),
        users: Vec<UserEntry>,
    ) -> Result<(), String> {
        use std::io::Write;
        let text = serde_json::to_string_pretty(&serde_json::json!({ "users": users }))
            .map_err(|e| format!("serialize: {e}"))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| {
                format!(
                    "the users registry {} is not writable ({e}); mount it read-write to manage users from the service, or edit the file by hand",
                    self.path
                )
            })?;
        f.set_len(0).map_err(|e| format!("truncate: {e}"))?;
        f.write_all(text.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        f.sync_all().map_err(|e| format!("sync: {e}"))?;
        state.0 = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        state.1 = users;
        Ok(())
    }

    /// Create a user (returns the new token, shown once) or change an existing one's
    /// scopes (returns None). Refuses anything that would leave the registry without
    /// an admin.
    pub async fn set_user(&self, spec: UserSpec) -> Result<Option<String>, String> {
        self.set_user_with_keys(spec, 0)
            .await
            .map(|(token, _)| token)
    }

    /// Create or update a user and issue additional keys in one registry write. If any
    /// validation or persistence step fails, neither the user change nor the keys are kept.
    pub async fn set_user_with_keys(
        &self,
        spec: UserSpec,
        add_keys: usize,
    ) -> Result<(Option<String>, Vec<String>), String> {
        if add_keys > 16 {
            return Err("add_keys must be between 0 and 16".into());
        }
        if let Some(h) = &spec.host {
            if !valid_host_name(h) {
                return Err(format!(
                    "host {h:?}: use letters, digits, '.', '_' or '-' (at most 64)"
                ));
            }
        }
        if let Some(root) = &spec.root_url {
            if !root.is_empty() && !valid_root_url(root) {
                return Err(format!(
                    "root URL {root:?} is not a simple absolute HTTP path"
                ));
            }
        }
        if !valid_user_name(&spec.name) {
            return Err("name must be 1-64 characters of letters, digits, '.', '_' or '-'".into());
        }
        if let Some(m) = &spec.modules {
            modules::parse_list(m)?;
        }
        if let Some(o) = &spec.oidc {
            if let Some(bad) = o.iter().find(|m| !crate::oidc::valid_mapping(m)) {
                return Err(format!(
                    "oidc entry {bad:?} must be sub:<subject> or email:<address>"
                ));
            }
        }
        self.entries().await; // make sure the state is current
        let mut state = self.state.lock().await;
        let mut users = state.1.clone();
        let created;
        let new_token;
        match users.iter_mut().find(|u| u.name == spec.name) {
            Some(u) => {
                created = false;
                new_token = None;
                if let Some(a) = spec.admin {
                    u.admin = a;
                }
                if let Some(c) = spec.collections {
                    u.collections = c;
                }
                if let Some(w) = spec.write_repos {
                    u.write_repos = w;
                }
                if let Some(m) = spec.modules {
                    u.modules = m;
                }
                if let Some(b) = spec.bundles {
                    u.bundles = b;
                }
                if let Some(o) = spec.oidc {
                    u.oidc = o;
                }
                if let Some(op) = spec.operator {
                    u.operator = op;
                }
                if let Some(h) = spec.host {
                    u.host = h;
                }
                if let Some(root) = spec.root_url {
                    u.root_url = root;
                }
            }
            None => {
                created = true;
                let token = generate_token();
                new_token = Some(token.clone());
                users.push(UserEntry {
                    name: spec.name.clone(),
                    token,
                    collections: spec.collections.unwrap_or_default(),
                    write_repos: spec.write_repos.unwrap_or_default(),
                    admin: spec.admin.unwrap_or(false),
                    modules: spec.modules.unwrap_or_default(),
                    bundles: spec.bundles.unwrap_or_default(),
                    oidc: spec.oidc.unwrap_or_default(),
                    operator: spec.operator.unwrap_or(false),
                    host: spec.host.unwrap_or_default(),
                    keys: vec![],
                    root_url: spec.root_url.unwrap_or_default(),
                });
            }
        }
        let mut added = Vec::new();
        if add_keys > 0 {
            let index = users
                .iter()
                .position(|u| u.name == spec.name)
                .expect("the user was just created or updated");
            let existing: Vec<String> = users
                .iter()
                .flat_map(|u| {
                    u.accepted_keys()
                        .into_iter()
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .collect();
            for _ in 0..add_keys {
                let key = generate_token();
                if existing.contains(&key) || added.contains(&key) {
                    return Err("generated a duplicate key; nothing changed".into());
                }
                added.push(key);
            }
            users[index].keys.extend(added.iter().cloned());
        }
        validate_registry_entries(&users)?;
        if !users.iter().any(|u| u.admin) {
            return Err("refusing: the registry must keep at least one admin".into());
        }
        self.persist(&mut state, users)?;
        debug_assert_eq!(created, new_token.is_some());
        Ok((new_token, added))
    }

    /// Remove a user. Refuses to remove the last admin.
    pub async fn delete_user(&self, name: &str) -> Result<bool, String> {
        self.entries().await;
        let mut state = self.state.lock().await;
        let mut users = state.1.clone();
        let before = users.len();
        users.retain(|u| u.name != name);
        if users.len() == before {
            return Ok(false);
        }
        if !users.iter().any(|u| u.admin) {
            return Err("refusing: the registry must keep at least one admin".into());
        }
        self.persist(&mut state, users)?;
        Ok(true)
    }

    /// Swap a user's token. The old token stops working as soon as the registry is persisted.
    pub async fn replace_token(&self, name: &str, new_token: &str) -> Result<(), String> {
        if new_token.is_empty() {
            return Err("token must not be empty".into());
        }
        self.entries().await;
        let mut state = self.state.lock().await;
        let mut users = state.1.clone();
        let Some(u) = users.iter_mut().find(|u| u.name == name) else {
            return Err(format!("no such user {name:?}"));
        };
        u.token = new_token.to_string();
        validate_registry_entries(&users)?;
        self.persist(&mut state, users)
    }

    /// Resolve a presented bearer token to its principal (constant-time against all
    /// entries so timing does not leak which one matched).
    pub async fn resolve(&self, presented: &str) -> Option<Principal> {
        if presented.is_empty() {
            return None;
        }
        let presented_bytes = presented.as_bytes();
        for entry in self.entries().await {
            let matched = entry
                .accepted_keys()
                .into_iter()
                .any(|key| bool::from(key.as_bytes().ct_eq(presented_bytes)));
            if matched {
                return Some(principal_of_entry(&entry));
            }
        }
        None
    }

    /// The principal of a registry user by name: what an OIDC session acts as.
    pub async fn resolve_name(&self, name: &str) -> Option<Principal> {
        self.entries()
            .await
            .iter()
            .find(|u| u.name == name)
            .map(principal_of_entry)
    }

    /// A copy of the registry entries (for OIDC identity mapping).
    pub async fn snapshot(&self) -> Vec<UserEntry> {
        self.entries().await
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
            modules: vec![],
            bundles: vec![],
            operator: false,
            host: String::new(),
            root_url: String::new(),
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

    #[test]
    fn root_urls_reject_traversal_and_noncanonical_paths() {
        for bad in [
            "/mcp/alice/../bob",
            "/mcp//alice",
            "/mcp/alice/.",
            "/mcp/alice/",
            "mcp/alice",
            "/mcp/alice?x=1",
        ] {
            assert!(!valid_root_url(bad), "accepted {bad:?}");
        }
        for good in ["/mcp/alice", "/mcp/alice/kb-read", "/mcp/alice.example"] {
            assert!(valid_root_url(good), "rejected {good:?}");
        }
        assert!(root_urls_overlap("/mcp/alice", "/mcp/alice/bob"));
        assert!(root_urls_overlap("/mcp/alice/bob", "/mcp/alice"));
        assert!(!root_urls_overlap("/mcp/alice", "/mcp/alice2"));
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

    #[tokio::test]
    async fn registry_supports_multiple_keys_and_root_isolation() {
        let dir = std::env::temp_dir().join(format!("rm-identity-roots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("users.json");
        let original = r#"{"users":[
            {"name":"alice","token":"alice-old","keys":["alice-agent"],"root_url":"/mcp/alice","admin":true},
            {"name":"bob","keys":["bob-key"],"root_url":"/mcp/bob"}
        ]}"#;
        std::fs::write(&path, original).unwrap();
        let reg = Registry::new(path.to_str().unwrap());
        for key in ["alice-old", "alice-agent"] {
            let p = reg.resolve(key).await.expect("either key resolves");
            assert_eq!(p.name, "alice");
            assert_eq!(p.root_url, "/mcp/alice");
        }
        let p = reg.resolve("bob-key").await.expect("bob key resolves");
        assert_eq!(p.name, "bob");
        assert_eq!(p.root_url, "/mcp/bob");
        assert!(reg.resolve("wrong").await.is_none());
        let listing = serde_json::to_string(&reg.list_users().await).unwrap();
        assert!(listing.contains("/mcp/alice"));
        assert!(listing.contains("key_fps"));
        assert!(!listing.contains("alice-agent"));

        let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::write(
            &path,
            r#"{"users":[
                {"name":"alice","token":"alice-old","keys":["alice-agent"],"root_url":"/mcp/alice","admin":true},
                {"name":"bob","keys":["bob-key"],"root_url":"/mcp/bob"},
                {"name":"mallory","keys":["alice-agent"]}
            ]}"#,
        )
        .unwrap();
        filetime_bump(&path, base + std::time::Duration::from_secs(5));
        assert!(
            reg.resolve("alice-old").await.is_some(),
            "duplicate key keeps previous state"
        );

        std::fs::write(
            &path,
            r#"{"users":[
                {"name":"alice","token":"alice-old","keys":["alice-agent"],"root_url":"/mcp/alice","admin":true},
                {"name":"bob","keys":["bob-key"],"root_url":"relative"}
            ]}"#,
        )
        .unwrap();
        filetime_bump(&path, base + std::time::Duration::from_secs(10));
        assert!(
            reg.resolve("bob-key").await.is_some(),
            "invalid root keeps previous state"
        );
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

#[cfg(test)]
mod admin_tests {
    use super::*;

    fn temp_registry(name: &str, json: &str) -> (Registry, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("rm-reg-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("users.json");
        std::fs::write(&path, json).unwrap();
        (Registry::new(path.to_str().unwrap()), dir)
    }

    const ONE_ADMIN: &str =
        r#"{"users":[{"name":"root","token":"root-token-0123456789","admin":true}]}"#;

    #[tokio::test]
    async fn create_update_and_list_without_tokens() {
        let (reg, dir) = temp_registry("crud", ONE_ADMIN);
        assert!(reg.writable());
        let token = reg
            .set_user(UserSpec {
                name: "ci".into(),
                collections: Some(vec!["acme/kb-main".into()]),
                modules: Some(vec!["kb-read".into(), "vault".into()]),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("a new user gets a token");
        assert_eq!(token.len(), 64);
        // the new token authenticates immediately, with its scopes
        let p = reg.resolve(&token).await.unwrap();
        assert_eq!(p.name, "ci");
        assert_eq!(p.modules, vec![Module::KbRead, Module::Vault]);
        assert!(!p.admin);
        assert!(
            !p.may_use(Module::Vault)
                && p.may_use(Module::KbRead)
                && !p.may_use(Module::KbWrite)
                && !p.may_use(Module::Admin)
        );
        // updating keeps the token and changes only what was given
        assert!(reg
            .set_user(UserSpec {
                name: "ci".into(),
                write_repos: Some(vec!["acme/kb-main".into()]),
                ..Default::default()
            })
            .await
            .unwrap()
            .is_none());
        let p = reg.resolve(&token).await.unwrap();
        assert_eq!(p.write_repos, vec!["acme/kb-main".to_string()]);
        assert_eq!(
            p.collections,
            vec!["acme/kb-main".to_string()],
            "untouched field kept"
        );
        // listings carry a fingerprint, never the token
        let listing = serde_json::to_string(&reg.list_users().await).unwrap();
        assert!(!listing.contains(&token) && !listing.contains("root-token"));
        assert!(listing.contains(&token_fingerprint(&token)));
        // the file is valid JSON a restart would read back
        let reread = Registry::new(dir.join("users.json").to_str().unwrap());
        assert_eq!(reread.resolve(&token).await.unwrap().name, "ci");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn add_keys_issues_multiple_keys_and_validates_roots() {
        let (reg, dir) = temp_registry("add-keys", ONE_ADMIN);
        let keys = reg
            .set_user_with_keys(
                UserSpec {
                    name: "root".into(),
                    ..Default::default()
                },
                2,
            )
            .await
            .unwrap()
            .1;
        assert_eq!(keys.len(), 2);
        for key in &keys {
            assert_eq!(key.len(), 64);
            let p = reg.resolve(key).await.unwrap();
            assert_eq!(p.name, "root");
        }
        let listing = serde_json::to_string(&reg.list_users().await).unwrap();
        assert!(!listing.contains(&keys[0]) && !listing.contains(&keys[1]));
        let root = reg
            .list_users()
            .await
            .into_iter()
            .find(|user| user.name == "root")
            .unwrap();
        assert_eq!(root.token_fp, token_fingerprint("root-token-0123456789"));
        assert_eq!(root.key_fps.len(), 3);
        assert!(root
            .key_fps
            .contains(&token_fingerprint("root-token-0123456789")));
        assert!(reg
            .set_user_with_keys(
                UserSpec {
                    name: "root".into(),
                    ..Default::default()
                },
                17,
            )
            .await
            .is_err());
        reg.set_user(UserSpec {
            name: "root".into(),
            root_url: Some("/mcp/root".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        let p = reg.resolve("root-token-0123456789").await.unwrap();
        assert_eq!(p.root_url, "/mcp/root");
        assert!(reg
            .set_user(UserSpec {
                name: "root".into(),
                root_url: Some("relative".into()),
                ..Default::default()
            })
            .await
            .is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn writes_reject_duplicate_roots_and_keys() {
        let (reg, dir) = temp_registry("root-writes", ONE_ADMIN);
        reg.set_user(UserSpec {
            name: "root".into(),
            root_url: Some("/mcp/root".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        let second_token = reg
            .set_user(UserSpec {
                name: "second".into(),
                root_url: Some("/mcp/second".into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert!(reg
            .set_user(UserSpec {
                name: "second".into(),
                root_url: Some("/mcp/root".into()),
                ..Default::default()
            })
            .await
            .is_err());
        assert!(reg
            .set_user(UserSpec {
                name: "third".into(),
                root_url: Some("/mcp/root".into()),
                ..Default::default()
            })
            .await
            .is_err());
        assert!(reg
            .set_user(UserSpec {
                name: "nested".into(),
                root_url: Some("/mcp/second/child".into()),
                ..Default::default()
            })
            .await
            .is_err());
        assert!(reg
            .replace_token("second", "root-token-0123456789")
            .await
            .is_err());
        assert!(reg.resolve(&second_token).await.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn user_and_additional_keys_are_created_atomically() {
        let (reg, dir) = temp_registry("atomic-keys", ONE_ADMIN);
        let before = std::fs::read_to_string(dir.join("users.json")).unwrap();
        assert!(reg
            .set_user_with_keys(
                UserSpec {
                    name: "new-user".into(),
                    ..Default::default()
                },
                17,
            )
            .await
            .is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("users.json")).unwrap(),
            before
        );
        assert!(!reg
            .list_users()
            .await
            .iter()
            .any(|user| user.name == "new-user"));
        let (token, keys) = reg
            .set_user_with_keys(
                UserSpec {
                    name: "new-user".into(),
                    ..Default::default()
                },
                2,
            )
            .await
            .unwrap();
        assert_eq!(token.as_ref().map(String::len), Some(64));
        assert_eq!(keys.len(), 2);
        for key in token.into_iter().chain(keys) {
            assert_eq!(reg.resolve(&key).await.unwrap().name, "new-user");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn guards_names_modules_and_last_admin() {
        let (reg, dir) = temp_registry("guards", ONE_ADMIN);
        for bad in ["", "has space", "slash/name", &"x".repeat(65), "tab\t"] {
            assert!(
                reg.set_user(UserSpec {
                    name: bad.into(),
                    ..Default::default()
                })
                .await
                .is_err(),
                "{bad:?}"
            );
        }
        assert!(reg
            .set_user(UserSpec {
                name: "u".into(),
                modules: Some(vec!["valt".into()]),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .contains("unknown module"));
        // cannot demote or delete the only admin
        assert!(reg
            .set_user(UserSpec {
                name: "root".into(),
                admin: Some(false),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .contains("at least one admin"));
        assert!(reg
            .delete_user("root")
            .await
            .unwrap_err()
            .contains("at least one admin"));
        assert_eq!(reg.list_users().await.len(), 1, "nothing changed");
        assert!(!reg.delete_user("nobody").await.unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn read_only_registry_gives_a_clear_error() {
        use std::os::unix::fs::PermissionsExt;
        let (reg, dir) = temp_registry("ro", ONE_ADMIN);
        let path = dir.join("users.json");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        // root can write regardless of mode bits, so only assert when the OS enforces it
        if !reg.writable() {
            let err = reg
                .set_user(UserSpec {
                    name: "x".into(),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(err.contains("not writable"), "{err}");
            assert_eq!(reg.list_users().await.len(), 1);
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn bad_module_names_in_the_file_keep_the_previous_state() {
        let (reg, dir) = temp_registry("badmod", ONE_ADMIN);
        assert_eq!(reg.list_users().await.len(), 1);
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(
            dir.join("users.json"),
            r#"{"users":[{"name":"root","token":"root-token-0123456789","admin":true,"modules":["vualt"]}]}"#,
        )
        .unwrap();
        // the typo must not silently change anyone's access: the old state stays
        let p = reg.resolve("root-token-0123456789").await.unwrap();
        assert!(p.modules.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
