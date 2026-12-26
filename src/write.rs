//! The single write point: kb pages written through the Gitea contents API.
//! Ports the kb CLI write commands (`kb new` / `kb update` / `kb archive`) so pages
//! committed by rustyMind are byte-shape-identical to CLI commits: same front matter,
//! same header bullets, same commit-message conventions, same secret-scan gate.
//!
//! Writes are disabled unless WRITE_GITEA_TOKEN *and* WRITE_REPO are set, and the
//! target repo must equal WRITE_REPO exactly. The token should belong to a dedicated
//! writer identity, not a repo-wide token.

use crate::config::Config;
use crate::header::{header_fields, strip_page_furniture, title_of};
use crate::scan::scan_text;
use crate::store::Store;
use anyhow::Context;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use tokio::sync::{Mutex, OwnedMutexGuard};

const HEADER_KEYS: [&str; 7] = [
    "kb-id",
    "importance",
    "tags",
    "updated",
    "summary",
    "origin",
    "superseded-by",
];

#[derive(Default)]
struct RepoLocks {
    by_repo: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl RepoLocks {
    fn get(&self, repo: &str) -> Arc<Mutex<()>> {
        let mut locks = self.by_repo.lock().unwrap_or_else(|p| p.into_inner());
        locks
            .entry(repo.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
}

#[derive(Clone)]
pub struct Writer {
    http: reqwest::Client,
    cfg: Config,
    /// The search index: resolves a kb-id to its file when the two differ.
    store: Option<Store>,
    /// Shared by clones so every write path on this service uses the same repo locks.
    locks: Arc<RepoLocks>,
}

/// The commit message with the requesting user as a trailer, e.g.
/// `kb: update memory-system` + blank line + `Written-by: sandbox-agent`.
fn commit_message(message: &str, by: &str) -> String {
    format!("{message}\n\nWritten-by: {by}")
}

fn is_ref_mismatch(status: reqwest::StatusCode, body: &str) -> bool {
    if !matches!(
        status,
        reqwest::StatusCode::CONFLICT
            | reqwest::StatusCode::FORBIDDEN
            | reqwest::StatusCode::UNPROCESSABLE_ENTITY
    ) {
        return false;
    }
    let body = body.to_ascii_lowercase();
    body.contains("cannot lock ref")
        || body.contains("ref-lock")
        || body.contains("ref mismatch")
        || (body.contains("expected") && body.contains("sha"))
}

fn id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*$").unwrap())
}

impl Writer {
    pub fn new(cfg: Config, store: Option<Store>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .expect("reqwest client");
        Writer {
            http,
            cfg,
            store,
            locks: Arc::new(RepoLocks::default()),
        }
    }

    pub(crate) async fn lock_repo(&self, repo: &str) -> OwnedMutexGuard<()> {
        self.locks.get(repo).lock_owned().await
    }

    fn token(&self) -> anyhow::Result<&str> {
        self.cfg
            .write_gitea_token
            .as_deref()
            .context("writes are disabled (WRITE_GITEA_TOKEN/WRITE_REPOS unset)")
    }

    /// `repo` must be one of the configured write repositories: the tool layer resolves
    /// which one is meant, this is the second line of defence.
    fn repo<'a>(&self, repo: &'a str) -> anyhow::Result<&'a str> {
        if self.cfg.write_repos().is_empty() {
            anyhow::bail!("writes are disabled (WRITE_REPOS unset)");
        }
        if !self.cfg.write_repos().iter().any(|r| r == repo) {
            anyhow::bail!(
                "{repo} is not a write repository of this server (configured: {})",
                self.cfg.write_repos().join(", ")
            );
        }
        Ok(repo)
    }

    fn path_for(&self, id: &str) -> anyhow::Result<String> {
        if !id_re().is_match(id) {
            anyhow::bail!("id must be a lowercase slug (a-z0-9-)");
        }
        Ok(format!(
            "{}/{}.md",
            self.cfg.git_prefix.trim_matches('/'),
            id
        ))
    }

    /// Split an id into an optional repo and a page path: full doc ids
    /// (`git:<repo>:<path>`) carry both, plain slugs/paths carry only the latter.
    fn normalize_id(id: &str) -> (Option<String>, String) {
        if let Some(rest) = id.strip_prefix("git:") {
            if let Some((repo, path)) = rest.split_once(':') {
                return (Some(repo.to_string()), path.to_string());
            }
        }
        (None, id.to_string())
    }

    /// Resolve an id to an existing page: (1) as a file path - plain slug
    /// (`kb/<id>.md`) or full doc id; (2) by `kb-id` header through the search
    /// index (for pages whose kb-id differs from their file stem); (3) among
    /// directory entries whose stem contains the id, verified against their
    /// parsed header. Returns (path, content, sha) or None.
    async fn resolve_page(
        &self,
        repo: &str,
        id: &str,
    ) -> anyhow::Result<Option<(String, String, String)>> {
        let (id_repo, id_path) = Self::normalize_id(id);
        if let Some(r) = &id_repo {
            if r != repo {
                anyhow::bail!("doc id names repo {r}, write target is {repo}");
            }
        }
        // (1) direct: slug or path form.
        if id_path.ends_with(".md") {
            if let Some((content, sha)) = self.get_file(repo, &id_path).await? {
                return Ok(Some((id_path, content, sha)));
            }
        } else if id_re().is_match(&id_path) {
            let path = self.path_for(&id_path)?;
            if let Some((content, sha)) = self.get_file(repo, &path).await? {
                return Ok(Some((path, content, sha)));
            }
        }
        // (2) kb-id header via the search index (fast; covers kb-id != stem).
        if let Some(store) = &self.store {
            if let Some(doc_id) = store.find_doc_id_by_kbid(&id_path).await? {
                if let Some(rest) = doc_id.strip_prefix("git:") {
                    if let Some((r, path)) = rest.split_once(':') {
                        if r == repo {
                            if let Some((content, sha)) = self.get_file(repo, path).await? {
                                return Ok(Some((path.to_string(), content, sha)));
                            }
                        }
                    }
                }
            }
        }
        // (3) stem-substring candidates from the directory listing, header-verified.
        if !id_path.contains('/') {
            let prefix = self.cfg.git_prefix.trim_matches('/');
            let url = format!(
                "{}/api/v1/repos/{}/contents/{}?ref={}",
                self.cfg.gitea_url, repo, prefix, self.cfg.git_ref
            );
            let token = self.token()?;
            let resp = self.auth(self.http.get(&url), token).send().await?;
            if resp.status().is_success() {
                let v: Value = resp.json().await?;
                if let Some(entries) = v.as_array() {
                    for e in entries {
                        let name = e["name"].as_str().unwrap_or("");
                        let stem = name.strip_suffix(".md").unwrap_or("");
                        if stem.is_empty() || stem == id_path || !stem.contains(&id_path) {
                            continue;
                        }
                        let path = format!("{prefix}/{name}");
                        if let Some((content, sha)) = self.get_file(repo, &path).await? {
                            let fields = header_fields(&content);
                            if fields.get("kb-id").map(|k| k == &id_path).unwrap_or(false) {
                                return Ok(Some((path, content, sha)));
                            }
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    fn auth(&self, req: reqwest::RequestBuilder, token: &str) -> reqwest::RequestBuilder {
        req.header("Authorization", format!("token {token}"))
    }

    /// Current file content + blob sha, or None when the page does not exist.
    async fn get_file(&self, repo: &str, path: &str) -> anyhow::Result<Option<(String, String)>> {
        let token = self.token()?;
        let url = format!(
            "{}/api/v1/repos/{}/contents/{}?ref={}",
            self.cfg.gitea_url, repo, path, self.cfg.git_ref
        );
        let resp = self.auth(self.http.get(&url), token).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            anyhow::bail!("Gitea contents GET -> HTTP {}", resp.status());
        }
        let v: Value = resp.json().await?;
        let encoded = v["content"]
            .as_str()
            .context("contents response without content")?;
        let content = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .context("base64 decode of file content")?,
        )?;
        let sha = v["sha"]
            .as_str()
            .context("contents response without sha")?
            .to_string();
        Ok(Some((content, sha)))
    }

    /// Commit one file. `by` is the rustyMind user who asked for it: the git author is the
    /// shared writer identity, so the user is recorded as a `Written-by` trailer.
    /// A ref conflict is retried once only when the file still has the content this operation
    /// read; a different concurrent edit is never overwritten.
    #[allow(clippy::too_many_arguments)]
    async fn put_file(
        &self,
        by: &str,
        repo: &str,
        path: &str,
        content: &str,
        message: &str,
        sha: Option<&str>,
        previous_content: Option<&str>,
    ) -> anyhow::Result<()> {
        let token = self.token()?;
        let url = format!(
            "{}/api/v1/repos/{}/contents/{}",
            self.cfg.gitea_url, repo, path
        );
        let mut expected_sha = sha.map(str::to_string);
        for attempt in 0..2 {
            let mut body = json!({
                "content": base64::engine::general_purpose::STANDARD.encode(content),
                "message": commit_message(message, by),
                "branch": self.cfg.git_ref,
            });
            if let Some(sha) = &expected_sha {
                body["sha"] = Value::String(sha.clone());
            }
            let resp = self
                .auth(self.http.put(&url), token)
                .json(&body)
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if status.is_success() {
                return Ok(());
            }
            let retry = attempt == 0
                && sha.is_some()
                && previous_content.is_some()
                && is_ref_mismatch(status, &text);
            if !retry {
                anyhow::bail!(
                    "Gitea contents PUT -> HTTP {status}: {}",
                    text.chars().take(200).collect::<String>()
                );
            }
            let Some((latest_content, latest_sha)) = self.get_file(repo, path).await? else {
                anyhow::bail!(
                    "Gitea contents PUT -> HTTP {status}: {}",
                    text.chars().take(200).collect::<String>()
                );
            };
            if latest_content != previous_content.unwrap() {
                anyhow::bail!(
                    "Gitea contents PUT -> HTTP {status}: {}",
                    text.chars().take(200).collect::<String>()
                );
            }
            expected_sha = Some(latest_sha);
        }
        unreachable!("the retry loop returns or fails")
    }

    /// Scan the rendered page; refuse on findings (line numbers only, never content).
    fn gate(&self, content: &str) -> anyhow::Result<()> {
        let findings = scan_text(content);
        if !findings.is_empty() {
            let where_: Vec<String> = findings
                .iter()
                .map(|(n, why)| format!("line {n}: [{why}]"))
                .collect();
            anyhow::bail!(
                "secret scan refused the write (line not shown): {}",
                where_.join(", ")
            );
        }
        Ok(())
    }

    /// The current text of a file of any repository the writer token can see, or None.
    pub async fn read_text_file(&self, repo: &str, path: &str) -> anyhow::Result<Option<String>> {
        Ok(self.get_file(repo, path).await?.map(|(c, _)| c))
    }

    /// Create or replace one text file in the agent-config repository (which is deliberately not
    /// one of the kb write repositories). Secret-scanned like a kb page; `by` becomes the
    /// `Written-by` trailer. Returns true when the file was created.
    pub async fn put_text_file(
        &self,
        by: &str,
        repo: &str,
        path: &str,
        content: &str,
        message: &str,
    ) -> anyhow::Result<bool> {
        let _guard = self.lock_repo(repo).await;
        self.put_text_file_locked(by, repo, path, content, message)
            .await
    }

    pub(crate) async fn put_text_file_locked(
        &self,
        by: &str,
        repo: &str,
        path: &str,
        content: &str,
        message: &str,
    ) -> anyhow::Result<bool> {
        self.gate(content)?;
        let current = self.get_file(repo, path).await?;
        if current.as_ref().is_some_and(|(c, _)| c == content) {
            return Ok(false);
        }
        self.put_file(
            by,
            repo,
            path,
            content,
            message,
            current.as_ref().map(|(_, sha)| sha.as_str()),
            current.as_ref().map(|(current, _)| current.as_str()),
        )
        .await?;
        Ok(current.is_none())
    }

    /// `kb new`: create a page. Refuses when it already exists.
    /// (The 8 args mirror the page schema 1:1 - a params struct would add indirection, not value.)
    #[allow(clippy::too_many_arguments)]
    pub async fn kb_new(
        &self,
        by: &str,
        repo: &str,
        id: &str,
        title: &str,
        body: &str,
        importance: &str,
        tags: &str,
        summary: &str,
        origin: &str,
    ) -> anyhow::Result<Value> {
        let repo = self.repo(repo)?.to_string();
        let _guard = self.lock_repo(&repo).await;
        let path = self.path_for(id)?;
        if let Some((existing, _, _)) = self.resolve_page(&repo, id).await? {
            anyhow::bail!("page {id} already exists at {existing} - use kb_update");
        }
        if body.trim().is_empty() {
            anyhow::bail!("empty body");
        }
        let mut head = std::collections::HashMap::new();
        head.insert("kb-id".to_string(), id.to_string());
        head.insert("importance".to_string(), importance.to_string());
        if !tags.is_empty() {
            head.insert("tags".to_string(), tags.to_string());
        }
        head.insert("updated".to_string(), now_iso());
        if !summary.is_empty() {
            head.insert("summary".to_string(), summary.to_string());
        }
        head.insert("origin".to_string(), origin.to_string());
        let tag_list: Vec<String> = tags
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let content = render_page(title, &tag_list, &head, body);
        self.gate(&content)?;
        self.put_file(
            by,
            &repo,
            &path,
            &content,
            &format!("kb: add {id} ({title})"),
            None,
            None,
        )
        .await?;
        Ok(json!({"ok": true, "repo": repo, "path": path, "id": id}))
    }

    /// `kb update`: replace fields and/or the body (optionally appended).
    #[allow(clippy::too_many_arguments)]
    pub async fn kb_update(
        &self,
        by: &str,
        repo: &str,
        id: &str,
        title: Option<&str>,
        importance: Option<&str>,
        tags: Option<&str>,
        summary: Option<&str>,
        origin: Option<&str>,
        superseded_by: Option<&str>,
        body: Option<&str>,
        append: bool,
    ) -> anyhow::Result<Value> {
        let repo = self.repo(repo)?.to_string();
        let _guard = self.lock_repo(&repo).await;
        let (path, content, sha) = self
            .resolve_page(&repo, id)
            .await?
            .context(format!("no page {id:?}"))?;
        let mut head = header_fields(&content);
        let new_title = match title {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => title_of(&content, ""),
        };
        for (key, value) in [
            ("importance", importance),
            ("tags", tags),
            ("origin", origin),
            ("summary", summary),
            ("superseded-by", superseded_by),
        ] {
            if let Some(v) = value {
                if !v.is_empty() {
                    head.insert(key.to_string(), v.to_string());
                }
            }
        }
        head.insert("updated".into(), now_iso());
        head.entry("kb-id".into()).or_insert_with(|| id.to_string());

        let old_body = strip_page_furniture(&content);
        let new_body = match body {
            Some(b) if !b.trim().is_empty() => {
                if append {
                    format!("{}\n\n{}", old_body.trim_end(), b.trim())
                } else {
                    b.to_string()
                }
            }
            _ => old_body,
        };
        let tag_list: Vec<String> = head
            .get("tags")
            .map(|t| {
                t.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let rendered = render_page(&new_title, &tag_list, &head, &new_body);
        self.gate(&rendered)?;
        let kbid = head.get("kb-id").cloned().unwrap_or_else(|| id.to_string());
        self.put_file(
            by,
            &repo,
            &path,
            &rendered,
            &format!("kb: update {kbid}"),
            Some(&sha),
            Some(&content),
        )
        .await?;
        Ok(json!({"ok": true, "repo": repo, "path": path, "id": kbid}))
    }

    /// `kb archive`: ARCHIVE: title prefix + archive tag + optional superseded-by.
    /// Archive, never delete.
    pub async fn kb_archive(
        &self,
        by: &str,
        repo: &str,
        id: &str,
        superseded_by: Option<&str>,
    ) -> anyhow::Result<Value> {
        let repo = self.repo(repo)?.to_string();
        let _guard = self.lock_repo(&repo).await;
        let (path, content, sha) = self
            .resolve_page(&repo, id)
            .await?
            .context(format!("no page {id:?}"))?;
        let mut head = header_fields(&content);
        let current_title = title_of(&content, id);
        let tags: Vec<String> = head
            .get("tags")
            .map(|t| {
                t.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        // Dedupe, keep order (same as the CLI).
        let mut seen = Vec::new();
        for t in tags
            .into_iter()
            .chain(std::iter::once("archive".to_string()))
        {
            if !seen.contains(&t) {
                seen.push(t);
            }
        }
        head.insert("tags".into(), seen.join(", "));
        if let Some(by) = superseded_by.filter(|b| !b.is_empty()) {
            head.insert("superseded-by".into(), by.to_string());
        }
        head.insert("updated".into(), now_iso());
        let title = if current_title.starts_with("ARCHIVE:") {
            current_title
        } else {
            format!("ARCHIVE: {current_title}")
        };
        let body = strip_page_furniture(&content);
        let rendered = render_page(&title, &seen, &head, &body);
        self.gate(&rendered)?;
        let mut message = format!("kb: archive {id}");
        if let Some(by) = superseded_by.filter(|b| !b.is_empty()) {
            message.push_str(&format!(" (superseded by {by})"));
        }
        self.put_file(
            by,
            &repo,
            &path,
            &rendered,
            &message,
            Some(&sha),
            Some(&content),
        )
        .await?;
        Ok(json!({"ok": true, "repo": repo, "path": path, "id": id, "archived": true}))
    }
}

/// Render a page exactly like the kb CLI `save`: front matter, header bullets, body.
pub fn render_page(
    title: &str,
    tags: &[String],
    head: &std::collections::HashMap<String, String>,
    body: &str,
) -> String {
    let mut out = String::from("---\n");
    out.push_str(&format!("title: {title}\n"));
    out.push_str("tags:\n");
    if tags.is_empty() {
        out.push_str("  []\n");
    } else {
        for t in tags {
            out.push_str(&format!("  - {t}\n"));
        }
    }
    out.push_str("---\n");
    for key in HEADER_KEYS {
        if let Some(value) = head.get(key) {
            if !value.is_empty() {
                if key == "kb-id" {
                    out.push_str(&format!("* **{key}:** `{value}`\n"));
                } else {
                    out.push_str(&format!("* **{key}:** {value}\n"));
                }
            }
        }
    }
    out.push('\n');
    out.push_str(body.trim());
    out.push('\n');
    out
}

/// ISO-8601 with local offset, no microseconds - the kb CLI `now()` shape.
pub fn now_iso() -> String {
    chrono::Local::now()
        .format("%Y-%m-%dT%H:%M:%S%:z")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn commit_message_names_the_requesting_user() {
        assert_eq!(
            commit_message("kb: update memory-system", "sandbox-agent"),
            "kb: update memory-system\n\nWritten-by: sandbox-agent"
        );
    }

    #[test]
    fn render_page_matches_cli_shape() {
        let mut head = HashMap::new();
        head.insert("kb-id".to_string(), "test-page".to_string());
        head.insert("importance".to_string(), "high".to_string());
        head.insert("tags".to_string(), "a, b".to_string());
        head.insert(
            "updated".to_string(),
            "2026-12-07T23:00:00+01:00".to_string(),
        );
        head.insert("origin".to_string(), "agent-run".to_string());
        let rendered = render_page(
            "Test Page",
            &["a".to_string(), "b".to_string()],
            &head,
            "Body text\n",
        );
        assert!(rendered.starts_with("---\ntitle: Test Page\ntags:\n  - a\n  - b\n---\n"));
        assert!(rendered.contains("* **kb-id:** `test-page`\n"));
        assert!(rendered.contains("* **importance:** high\n"));
        assert!(rendered.ends_with("Body text\n"));
        // Round trip: the sidecar header parse must read back what we render.
        let fields = header_fields(&rendered);
        assert_eq!(fields["kb-id"], "test-page");
        assert_eq!(fields["importance"], "high");
        // "origin" is the last free-text field before the body: kept (the
        // Python-parity drop was removed 2026-12-13, see header.rs).
        assert_eq!(fields["origin"], "agent-run");
        assert_eq!(fields["updated"], "2026-12-07T23:00:00+01:00");
    }

    #[test]
    fn id_validation() {
        let cfg = Config {
            write_gitea_token: Some("t".into()),
            ..Config::with_live(|l| l.write_repos = vec!["acme/x".into(), "acme/y".into()])
        };
        let w = Writer {
            http: reqwest::Client::new(),
            cfg,
            store: None,
            locks: Arc::new(RepoLocks::default()),
        };
        assert!(w.path_for("good-slug-1").is_ok());
        assert!(w.path_for("Bad_Slug").is_err());
        assert!(w.path_for("upper").is_ok()); // lowercase letters are a valid slug
        assert!(w.path_for("-lead").is_err());
    }

    #[test]
    fn normalize_id_forms() {
        assert_eq!(
            Writer::normalize_id("access-map"),
            (None, "access-map".to_string())
        );
        assert_eq!(
            Writer::normalize_id("git:acme/kb-test:kb/foo-bar.md"),
            (
                Some("acme/kb-test".to_string()),
                "kb/foo-bar.md".to_string()
            )
        );
        assert_eq!(
            Writer::normalize_id("git:bare"),
            (None, "git:bare".to_string())
        );
    }

    #[test]
    fn ref_conflicts_are_classified_narrowly() {
        assert!(is_ref_mismatch(
            reqwest::StatusCode::FORBIDDEN,
            "cannot lock ref refs/heads/main: is at abc but expected def"
        ));
        assert!(is_ref_mismatch(
            reqwest::StatusCode::CONFLICT,
            "ref mismatch: expected sha"
        ));
        assert!(!is_ref_mismatch(
            reqwest::StatusCode::FORBIDDEN,
            "permission denied"
        ));
        assert!(!is_ref_mismatch(
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "cannot lock ref"
        ));
    }

    #[tokio::test]
    async fn cloned_writers_share_locks_but_not_across_repositories() {
        let cfg = Config {
            write_gitea_token: Some("t".into()),
            ..Config::with_live(|l| l.write_repos = vec!["acme/a".into(), "acme/b".into()])
        };
        let writer = Writer::new(cfg, None);
        let clone = writer.clone();
        let guard = writer.lock_repo("acme/a").await;
        assert!(clone.locks.get("acme/a").try_lock().is_err());
        let independent = clone.locks.get("acme/b");
        let _independent = independent.try_lock().unwrap();
        drop(guard);
    }
}
