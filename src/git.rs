//! Git source adapter: markdown pages read from Gitea via the archive API.
//!
//! One HTTP call per repo: Gitea's archive endpoint returns the whole tree as a
//! tarball. Pages are keyed `git:<repo>:<path>`, stable across content edits and
//! changing only on rename/delete. The repo is the collection, so per-person
//! separation works at query time. The version stamp is the content hash: an
//! unchanged page is never re-embedded.

use crate::config::Config;
use crate::header::title_of;
use anyhow::Context;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TARBALL_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Doc {
    pub id: String,
    pub title: String,
    /// Body without front matter (what gets embedded).
    pub text: String,
    pub url: String,
    pub coll: String,
    /// "sha256:<hex of body>" - the content-hash version stamp.
    pub updated_at: String,
}

/// Per-key cache: (inserted_at, bytes).
type EntryCache = HashMap<String, (Instant, Vec<u8>)>;

#[derive(Clone)]
pub struct Git {
    http: reqwest::Client,
    cfg: Config,
    cache: Arc<Mutex<EntryCache>>,
}

impl Git {
    pub fn new(cfg: Config) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .expect("reqwest client");
        Git {
            http,
            cfg,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.header("Authorization", format!("token {}", self.cfg.gitea_token))
    }

    /// Fetch (and briefly cache) a repo tree tarball. Returns None for an empty repo
    /// (no commits yet) - that is not a fetch failure.
    pub(crate) async fn tarball(&self, repo: &str) -> anyhow::Result<Option<Vec<u8>>> {
        {
            let cache = self.cache.lock().unwrap();
            if let Some((at, bytes)) = cache.get(repo) {
                if at.elapsed() < TARBALL_CACHE_TTL {
                    return Ok(Some(bytes.clone()));
                }
            }
        }
        let url = format!(
            "{}/api/v1/repos/{}/archive/{}.tar.gz",
            self.cfg.gitea_url, repo, self.cfg.git_ref
        );
        let resp = self.auth(self.http.get(&url)).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            if self.repo_is_empty(repo).await? {
                tracing::info!("git {repo}: no commits yet, nothing to index");
                return Ok(None);
            }
            anyhow::bail!("{repo}: archive {} -> HTTP 404", self.cfg.git_ref);
        }
        let status = resp.status();
        let bytes = resp.bytes().await.context("read archive body")?;
        if !status.is_success() {
            anyhow::bail!("{repo}: archive {} -> HTTP {status}", self.cfg.git_ref);
        }
        let bytes = bytes.to_vec();
        self.cache
            .lock()
            .unwrap()
            .insert(repo.to_string(), (Instant::now(), bytes.clone()));
        Ok(Some(bytes))
    }

    /// Drop the cached archive of `repo` (after a write, so the next read sees it).
    pub(crate) fn forget(&self, repo: &str) {
        self.cache.lock().unwrap().remove(repo);
    }

    async fn repo_is_empty(&self, repo: &str) -> anyhow::Result<bool> {
        let url = format!("{}/api/v1/repos/{}", self.cfg.gitea_url, repo);
        let Ok(resp) = self.auth(self.http.get(&url)).send().await else {
            return Ok(false);
        };
        let Ok(json) = resp.json::<serde_json::Value>().await else {
            return Ok(false);
        };
        Ok(json.get("empty").and_then(|v| v.as_bool()).unwrap_or(false))
    }

    /// Every markdown page of one repo under the configured prefix.
    pub async fn repo_docs(&self, repo: &str) -> anyhow::Result<Vec<Doc>> {
        let Some(raw) = self.tarball(repo).await? else {
            return Ok(vec![]);
        };
        let prefix = format!("{}/", self.cfg.git_prefix.trim_matches('/'));
        let mut docs = Vec::new();
        let mut archive = tar::Archive::new(GzDecoder::new(raw.as_slice()));
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.to_string_lossy().to_string();
            // Gitea prefixes every entry with `<repo>-<ref>/`.
            let path = match path.split_once('/') {
                Some((_, rest)) => rest.to_string(),
                None => path,
            };
            // Gitea tarballs hold files and dirs; dir entries end in "/" so the
            // ".md" suffix check is the file filter (tar 0.4 Header has no is_file).
            if !path.ends_with(".md") {
                continue;
            }
            if !path.starts_with(&prefix) {
                continue;
            }
            let mut text = String::new();
            std::io::Read::read_to_string(&mut entry, &mut text)?;
            // Gitea's UTF-8 lossy replacement matches the sidecar's decode(..., "replace").
            let text = String::from_utf8_lossy(text.as_bytes()).to_string();
            let stem = path
                .rsplit('/')
                .next()
                .unwrap_or(&path)
                .trim_end_matches(".md");
            // Front matter is metadata, not knowledge: chunk only the body.
            let body = strip_leading_front_matter(&text);
            let hash = Sha256::digest(body.as_bytes());
            docs.push(Doc {
                id: format!("git:{repo}:{path}"),
                title: title_of(&text, stem),
                text: body,
                url: format!(
                    "{gitea}/{repo}/src/branch/{git_ref}/{path}",
                    gitea = self.cfg.gitea_url,
                    repo = repo,
                    git_ref = self.cfg.git_ref,
                    path = path,
                ),
                coll: repo.to_string(),
                updated_at: format!("sha256:{}", hex::encode(hash)),
            });
        }
        Ok(docs)
    }

    /// Full Markdown pages from one repo, for migration into another backend.
    /// The tarball is read once and every page is returned with its repository-relative path.
    pub(crate) async fn repo_markdown(&self, repo: &str) -> anyhow::Result<Vec<(String, String)>> {
        let Some(raw) = self.tarball(repo).await? else {
            return Ok(vec![]);
        };
        let prefix = format!("{}/", self.cfg.git_prefix.trim_matches('/'));
        let mut pages = Vec::new();
        let mut archive = tar::Archive::new(GzDecoder::new(raw.as_slice()));
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.to_string_lossy().to_string();
            let path = match path.split_once('/') {
                Some((_, rest)) => rest.to_string(),
                None => path,
            };
            if !path.ends_with(".md") || !path.starts_with(&prefix) {
                continue;
            }
            let mut text = String::new();
            std::io::Read::read_to_string(&mut entry, &mut text)?;
            pages.push((path, String::from_utf8_lossy(text.as_bytes()).to_string()));
        }
        Ok(pages)
    }

    /// Pages of every configured repo. Errors abort the whole pass (a transient 5xx
    /// must not drop a repo's page set from the index - the indexer deletes what is
    /// no longer listed).
    pub async fn list_docs(&self) -> anyhow::Result<Vec<Doc>> {
        let mut docs = Vec::new();
        let mut failed = Vec::new();
        for repo in &self.cfg.git_repos {
            match self.repo_docs(repo).await {
                Ok(found) => {
                    tracing::info!("git {repo}: {} pages", found.len());
                    docs.extend(found);
                }
                Err(e) => {
                    tracing::warn!("git repo {repo}: {e:#}");
                    failed.push(repo.clone());
                }
            }
        }
        if !failed.is_empty() {
            anyhow::bail!("git source incomplete: {}", failed.join(", "));
        }
        Ok(docs)
    }

    /// Full markdown of one page, or one named section. Read through the contents API
    /// (single file) instead of the tarball cache.
    pub async fn get_page(&self, doc_id: &str, section: &str) -> anyhow::Result<String> {
        let rest = doc_id
            .strip_prefix("git:")
            .context("not a git page id")
            .map_err(anyhow::Error::msg)?;
        let (repo, path) = rest
            .split_once(':')
            .with_context(|| format!("not a git page id: {doc_id}"))?;
        if !self.cfg.git_repos.iter().any(|r| r == repo) {
            anyhow::bail!("repo {repo} is not configured");
        }
        let url = format!(
            "{}/api/v1/repos/{}/contents/{}?ref={}",
            self.cfg.gitea_url, repo, path, self.cfg.git_ref
        );
        let resp = self.auth(self.http.get(&url)).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("no page {doc_id} at {}", self.cfg.git_ref);
        }
        let json: serde_json::Value = resp.json().await?;
        let encoded = json["content"]
            .as_str()
            .context("contents response without content")?;
        use base64::Engine;
        let raw =
            String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(encoded)?)
                .to_string();
        let text = strip_leading_front_matter(&raw);
        if section.is_empty() {
            return Ok(text);
        }
        Ok(self.section_text(&text, section))
    }

    /// One heading's section: that heading, everything under it, stopping at the same
    /// level. A wrong name answers with the page's headings (JSON) so the caller can
    /// pick one - same contract as the sidecar.
    pub fn section_text(&self, text: &str, wanted: &str) -> String {
        section_text(text, wanted)
    }
}

pub(crate) fn section_text(text: &str, wanted: &str) -> String {
    let wanted_lower = wanted.to_lowercase();
    let lines: Vec<&str> = text.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start_matches('#');
        if !line.starts_with('#') || !trimmed.trim().to_lowercase().contains(&wanted_lower) {
            continue;
        }
        let level = line.len() - line.trim_start_matches('#').len();
        let mut out = vec![*line];
        for following in &lines[index + 1..] {
            if following.starts_with('#') {
                let flevel = following.len() - following.trim_start_matches('#').len();
                if flevel <= level {
                    break;
                }
            }
            out.push(following);
        }
        return out.join("\n").trim().to_string();
    }
    serde_json::json!({
        "error": format!("no section {wanted:?}"),
        "headings": headings(text).into_iter().take(40).collect::<Vec<_>>(),
    })
    .to_string()
}

pub(crate) fn headings(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.starts_with('#'))
        .map(|l| l.trim_start_matches('#').trim().to_string())
        .collect()
}

/// Body without the leading `--- ... ---` block (front matter is metadata).
pub(crate) fn strip_leading_front_matter(text: &str) -> String {
    use regex::Regex;
    use std::sync::OnceLock;
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?s)^---\s*\n.*?\n---").unwrap());
    if let Some(m) = re.find(text) {
        return text[m.end()..].trim_start().to_string();
    }
    text.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn front_matter_is_stripped() {
        let t = "---\ntitle: T\n---\nBody\n";
        assert_eq!(strip_leading_front_matter(t), "Body\n"); // lstrip only: trailing kept, sidecar parity
        assert_eq!(strip_leading_front_matter("no fm"), "no fm");
    }

    #[test]
    fn section_stops_at_same_level() {
        let git = Git::new(test_config());
        let text = "# A\naa\n## A1\na1\n# B\nbb\n";
        let sec = git.section_text(text, "A1");
        assert!(sec.contains("a1"));
        assert!(!sec.contains("bb"));
        let missing = git.section_text(text, "nope");
        assert!(missing.contains("no section"));
        assert!(missing.contains("headings"));
    }

    fn test_config() -> Config {
        Config {
            gitea_token: "x".into(),
            git_repos: vec!["a/b".into()],
            gitea_url: "https://example.invalid".into(),
            ..Default::default()
        }
    }
}
