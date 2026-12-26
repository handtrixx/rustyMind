//! In-memory KB store with immediate encrypted disk persistence.
//!
//! The in-memory map is the primary store. Every accepted mutation is serialized to an
//! encrypted snapshot and atomically renamed into place before the operation returns. The
//! snapshot uses ChaCha20-Poly1305 with a key derived from the configured secret. Git export
//! is deliberately separate: it produces plaintext Markdown for Obsidian-compatible tools.

use crate::config::Config;
use crate::git::{section_text, strip_leading_front_matter, Doc, Git};
use crate::header::{header_fields, strip_page_furniture, title_of};
use crate::scan::scan_text;
use crate::write::{now_iso, render_page, Writer};
use anyhow::{Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

const SNAPSHOT_VERSION: u32 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const AAD: &[u8] = b"rustymind-kb-snapshot-v1";
const HKDF_INFO: &[u8] = b"rustymind-kb-snapshot-key-v1";

type Pages = BTreeMap<String, BTreeMap<String, MemoryPage>>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryPage {
    pub collection: String,
    pub path: String,
    pub title: String,
    pub markdown: String,
    pub updated_at: String,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    pages: Vec<MemoryPage>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped: usize,
    pub replaced: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExportFile {
    pub collection: String,
    pub path: String,
    pub markdown: String,
}

struct Inner {
    cfg: Config,
    path: PathBuf,
    cipher: Arc<ChaCha20Poly1305>,
    state: Mutex<Pages>,
}

#[derive(Clone)]
pub struct MemoryKb {
    inner: Arc<Inner>,
}

impl MemoryKb {
    /// Open a store, loading and authenticating an existing snapshot when present.
    /// A missing snapshot is an empty store; a corrupt or wrongly keyed snapshot is fatal.
    pub async fn open(cfg: Config, path: impl Into<PathBuf>, key: &str) -> Result<Self> {
        if key.is_empty() {
            anyhow::bail!("KB encryption key must not be empty");
        }
        let (_prk, hk) = Hkdf::<Sha256>::extract(None, key.as_bytes());
        let mut okm = [0u8; KEY_LEN];
        hk.expand(HKDF_INFO, &mut okm)
            .map_err(|e| anyhow::anyhow!("hkdf expand: {e}"))?;
        let cipher = Arc::new(ChaCha20Poly1305::new((&okm).into()));
        let kb = MemoryKb {
            inner: Arc::new(Inner {
                cfg,
                path: path.into(),
                cipher,
                state: Mutex::new(BTreeMap::new()),
            }),
        };
        kb.load().await?;
        Ok(kb)
    }

    /// Open using a compose-provided environment variable. The value is never logged.
    pub async fn from_env(cfg: Config, path: impl Into<PathBuf>, variable: &str) -> Result<Self> {
        let key = std::env::var(variable)
            .with_context(|| format!("{variable} is required for the in-memory KB store"))?;
        Self::open(cfg, path, &key).await
    }

    async fn load(&self) -> Result<()> {
        let path = self.inner.path.clone();
        let cipher = self.inner.cipher.clone();
        let loaded = tokio::task::spawn_blocking(move || read_snapshot(&path, &cipher))
            .await
            .context("snapshot loader task")??;
        if let Some(pages) = loaded {
            *self.inner.state.lock().await = pages;
        }
        Ok(())
    }

    async fn persist(&self, pages: &Pages) -> Result<()> {
        let snapshot = Snapshot {
            version: SNAPSHOT_VERSION,
            pages: pages
                .values()
                .flat_map(|collection| collection.values().cloned())
                .collect(),
        };
        let plaintext = serde_json::to_vec(&snapshot).context("serialize KB snapshot")?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ciphertext = self
            .inner
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt KB snapshot"))?;
        let mut bytes = nonce.to_vec();
        bytes.extend_from_slice(&ciphertext);
        let path = self.inner.path.clone();
        tokio::task::spawn_blocking(move || write_atomic(&path, &bytes))
            .await
            .context("snapshot writer task")?
    }

    async fn mutate(&self, change: impl FnOnce(&mut Pages) -> Result<()>) -> Result<()> {
        let mut state = self.inner.state.lock().await;
        let previous = state.clone();
        if let Err(error) = change(&mut state) {
            *state = previous;
            return Err(error);
        }
        if let Err(error) = self.persist(&state).await {
            *state = previous;
            return Err(error);
        }
        Ok(())
    }

    fn repo(&self, repo: &str) -> Result<String> {
        let configured = self.inner.cfg.write_repos();
        if configured.is_empty() {
            anyhow::bail!("writes are disabled (WRITE_REPOS unset)");
        }
        if !configured.iter().any(|r| r == repo) {
            anyhow::bail!(
                "{repo} is not a write repository of this server (configured: {})",
                configured.join(", ")
            );
        }
        Ok(repo.to_string())
    }

    fn path_for(&self, id: &str) -> Result<String> {
        static ID_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = ID_RE.get_or_init(|| regex::Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*$").unwrap());
        if !re.is_match(id) {
            anyhow::bail!("id must be a lowercase slug (a-z0-9-)");
        }
        Ok(format!(
            "{}/{}.md",
            self.inner.cfg.git_prefix.trim_matches('/'),
            id
        ))
    }

    fn normalize_id(id: &str) -> (Option<String>, String) {
        if let Some(rest) = id.strip_prefix("git:") {
            if let Some((repo, path)) = rest.split_once(':') {
                return (Some(repo.to_string()), path.to_string());
            }
        }
        (None, id.to_string())
    }

    pub(crate) fn validate_location(collection: &str, path: &str) -> Result<()> {
        if collection.trim().is_empty() {
            anyhow::bail!("collection must not be empty");
        }
        if path.is_empty()
            || path.starts_with('/')
            || path.contains('\\')
            || path.contains('\0')
            || !path.ends_with(".md")
            || path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || collection
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            anyhow::bail!("invalid KB collection or page path");
        }
        Ok(())
    }

    fn ensure_safe(markdown: &str) -> Result<()> {
        let findings = scan_text(markdown);
        if findings.is_empty() {
            return Ok(());
        }
        let locations = findings
            .iter()
            .map(|(line, why)| format!("line {line}: [{why}]"))
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::bail!("secret scan refused the write (line not shown): {locations}")
    }

    pub async fn get_page(&self, collection: &str, path: &str) -> Option<MemoryPage> {
        self.inner
            .state
            .lock()
            .await
            .get(collection)
            .and_then(|pages| pages.get(path))
            .cloned()
    }

    pub fn collections(&self) -> Vec<String> {
        self.inner.cfg.git_repos.clone()
    }

    pub async fn list_pages(&self, collection: Option<&str>) -> Vec<MemoryPage> {
        let state = self.inner.state.lock().await;
        state
            .iter()
            .filter(|(name, _)| collection.is_none_or(|wanted| wanted == name.as_str()))
            .flat_map(|(_, pages)| pages.values().cloned())
            .collect()
    }

    async fn resolve_page(&self, repo: &str, id: &str) -> Result<Option<MemoryPage>> {
        let (id_repo, id_path) = Self::normalize_id(id);
        if let Some(named) = id_repo {
            if named != repo {
                anyhow::bail!("doc id names repo {named}, write target is {repo}");
            }
        }
        let direct = if id_path.ends_with(".md") {
            id_path.clone()
        } else if regex::Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*$")
            .unwrap()
            .is_match(&id_path)
        {
            self.path_for(&id_path)?
        } else {
            return Ok(None);
        };
        if let Some(page) = self.get_page(repo, &direct).await {
            return Ok(Some(page));
        }
        for page in self.list_pages(Some(repo)).await {
            let fields = header_fields(&page.markdown);
            let stem = page
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&page.path)
                .trim_end_matches(".md");
            if fields.get("kb-id").map(|v| v == &id_path).unwrap_or(false)
                || (!id_path.contains('/') && stem.contains(&id_path))
            {
                return Ok(Some(page));
            }
        }
        Ok(None)
    }

    pub async fn create_page(
        &self,
        by: &str,
        collection: &str,
        path: &str,
        markdown: String,
    ) -> Result<()> {
        Self::validate_location(collection, path)?;
        Self::ensure_safe(&markdown)?;
        let page = MemoryPage {
            collection: collection.to_string(),
            path: path.to_string(),
            title: title_of(&markdown, path.trim_end_matches(".md")),
            markdown,
            updated_at: now_iso(),
            updated_by: by.to_string(),
        };
        self.mutate(|state| {
            let pages = state.entry(collection.to_string()).or_default();
            if pages.contains_key(path) {
                anyhow::bail!("page {path} already exists");
            }
            pages.insert(path.to_string(), page);
            Ok(())
        })
        .await
    }

    pub async fn update_page(
        &self,
        by: &str,
        collection: &str,
        path: &str,
        markdown: String,
    ) -> Result<()> {
        Self::validate_location(collection, path)?;
        Self::ensure_safe(&markdown)?;
        let page = MemoryPage {
            collection: collection.to_string(),
            path: path.to_string(),
            title: title_of(&markdown, path.trim_end_matches(".md")),
            markdown,
            updated_at: now_iso(),
            updated_by: by.to_string(),
        };
        self.mutate(|state| {
            let pages = state.get_mut(collection).context("page does not exist")?;
            if !pages.contains_key(path) {
                anyhow::bail!("page {path} does not exist");
            }
            pages.insert(path.to_string(), page);
            Ok(())
        })
        .await
    }

    /// KB-compatible create operation, using the same page renderer as the Git writer.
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
    ) -> Result<Value> {
        let repo = self.repo(repo)?;
        let path = self.path_for(id)?;
        if self.resolve_page(&repo, id).await?.is_some() {
            anyhow::bail!("page {id} already exists - use kb_update");
        }
        if body.trim().is_empty() {
            anyhow::bail!("empty body");
        }
        let mut head = HashMap::new();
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
        let tag_list = split_tags(tags);
        let markdown = render_page(title, &tag_list, &head, body);
        self.create_page(by, &repo, &path, markdown).await?;
        Ok(json!({"ok": true, "repo": repo, "path": path, "id": id}))
    }

    /// KB-compatible update operation, including append and metadata changes.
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
    ) -> Result<Value> {
        let repo = self.repo(repo)?;
        let (path, current) = self
            .resolve_page(&repo, id)
            .await?
            .map(|page| (page.path.clone(), page.markdown.clone()))
            .context("no page")?;
        let mut head = header_fields(&current);
        let new_title = match title {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => title_of(&current, ""),
        };
        for (key, value) in [
            ("importance", importance),
            ("tags", tags),
            ("origin", origin),
            ("summary", summary),
            ("superseded-by", superseded_by),
        ] {
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                head.insert(key.to_string(), value.to_string());
            }
        }
        head.insert("updated".into(), now_iso());
        head.entry("kb-id".into()).or_insert_with(|| id.to_string());
        let old_body = strip_page_furniture(&current);
        let new_body = match body {
            Some(body) if !body.trim().is_empty() => {
                if append {
                    format!("{}\n\n{}", old_body.trim_end(), body.trim())
                } else {
                    body.to_string()
                }
            }
            _ => old_body,
        };
        let markdown = render_page(
            &new_title,
            &split_tags(head.get("tags").map(String::as_str).unwrap_or("")),
            &head,
            &new_body,
        );
        self.update_page(by, &repo, &path, markdown).await?;
        let kbid = head.get("kb-id").cloned().unwrap_or_else(|| id.to_string());
        Ok(json!({"ok": true, "repo": repo, "path": path, "id": kbid}))
    }

    /// KB-compatible archive operation. Archiving never deletes the page.
    pub async fn kb_archive(
        &self,
        by: &str,
        repo: &str,
        id: &str,
        superseded_by: Option<&str>,
    ) -> Result<Value> {
        let repo = self.repo(repo)?;
        let current = self.resolve_page(&repo, id).await?.context("no page")?;
        let path = current.path.clone();
        let mut head = header_fields(&current.markdown);
        let current_title = title_of(&current.markdown, id);
        let mut tags = split_tags(head.get("tags").map(String::as_str).unwrap_or(""));
        if !tags.iter().any(|tag| tag == "archive") {
            tags.push("archive".to_string());
        }
        head.insert("tags".into(), tags.join(", "));
        if let Some(by) = superseded_by.filter(|value| !value.is_empty()) {
            head.insert("superseded-by".into(), by.to_string());
        }
        head.insert("updated".into(), now_iso());
        let title = if current_title.starts_with("ARCHIVE:") {
            current_title
        } else {
            format!("ARCHIVE: {current_title}")
        };
        let markdown = render_page(
            &title,
            &tags,
            &head,
            &strip_page_furniture(&current.markdown),
        );
        self.update_page(by, &repo, &path, markdown).await?;
        Ok(json!({"ok": true, "repo": repo, "path": path, "id": id, "archived": true}))
    }

    /// Pages in the shape consumed by the existing indexer.
    pub async fn repo_docs(&self, repo: &str) -> Result<Vec<Doc>> {
        let prefix = format!("{}/", self.inner.cfg.git_prefix.trim_matches('/'));
        let mut docs = Vec::new();
        for page in self.list_pages(Some(repo)).await {
            if !page.path.starts_with(&prefix) {
                continue;
            }
            let body = strip_leading_front_matter(&page.markdown);
            let hash = Sha256::digest(body.as_bytes());
            docs.push(Doc {
                id: format!("git:{repo}:{}", page.path),
                title: page.title.clone(),
                text: body,
                url: format!("memory://{repo}/{}", page.path),
                coll: repo.to_string(),
                updated_at: format!("sha256:{}", hex::encode(hash)),
            });
        }
        Ok(docs)
    }

    pub async fn list_docs(&self) -> Result<Vec<Doc>> {
        let mut docs = Vec::new();
        for repo in &self.inner.cfg.git_repos {
            docs.extend(self.repo_docs(repo).await?);
        }
        Ok(docs)
    }

    pub async fn get_doc_page(&self, doc_id: &str, section: &str) -> Result<String> {
        let rest = doc_id.strip_prefix("git:").context("not a git page id")?;
        let (repo, path) = rest
            .split_once(':')
            .with_context(|| format!("not a git page id: {doc_id}"))?;
        if !self.inner.cfg.git_repos.iter().any(|r| r == repo) {
            anyhow::bail!("repo {repo} is not configured");
        }
        let page = self
            .get_page(repo, path)
            .await
            .with_context(|| format!("no page {doc_id}"))?;
        let text = strip_leading_front_matter(&page.markdown);
        if section.is_empty() {
            return Ok(text);
        }
        Ok(section_text(&text, section))
    }

    /// Plaintext, Obsidian-compatible Markdown files for an optional Git export adapter.
    pub async fn export_markdown(&self, collection: Option<&str>) -> Vec<ExportFile> {
        self.list_pages(collection)
            .await
            .into_iter()
            .map(|page| {
                let head = header_fields(&page.markdown);
                let tags = split_tags(head.get("tags").map(String::as_str).unwrap_or(""));
                let markdown = render_page(
                    &page.title,
                    &tags,
                    &head,
                    &strip_page_furniture(&page.markdown),
                );
                ExportFile {
                    collection: page.collection,
                    path: page.path,
                    markdown,
                }
            })
            .collect()
    }

    /// Import pages in one transaction. Identical pages are skipped; conflicting pages fail
    /// unless `replace` is explicitly enabled. The encrypted snapshot is written once.
    pub async fn import_pages(
        &self,
        pages: Vec<MemoryPage>,
        replace: bool,
    ) -> Result<ImportReport> {
        let mut incoming = Pages::new();
        for page in pages {
            anyhow::ensure!(
                self.collections()
                    .iter()
                    .any(|item| item == &page.collection),
                "collection {:?} is not configured",
                page.collection
            );
            Self::validate_location(&page.collection, &page.path)?;
            Self::ensure_safe(&page.markdown)?;
            let collection = incoming.entry(page.collection.clone()).or_default();
            if collection.insert(page.path.clone(), page).is_some() {
                anyhow::bail!("duplicate page in import input");
            }
        }
        if incoming.is_empty() {
            return Ok(ImportReport::default());
        }
        let mut report = ImportReport::default();
        self.mutate(|state| {
            for (collection, pages) in incoming {
                let target = state.entry(collection.clone()).or_default();
                for (path, page) in pages {
                    match target.get(&path) {
                        Some(existing) if existing.markdown == page.markdown => {
                            report.skipped += 1;
                        }
                        Some(_) if !replace => {
                            anyhow::bail!("conflicting page {collection}/{path}");
                        }
                        Some(_) => {
                            target.insert(path, page);
                            report.replaced += 1;
                        }
                        None => {
                            target.insert(path, page);
                            report.imported += 1;
                        }
                    }
                }
            }
            Ok(())
        })
        .await?;
        Ok(report)
    }

    /// Import full Markdown pages from the current Gitea adapter. No automatic import happens
    /// at startup; this is an explicit admin migration operation.
    pub async fn import_git(
        &self,
        git: &Git,
        only: Option<&str>,
        replace: bool,
    ) -> Result<ImportReport> {
        let collections = match only {
            Some(collection) => {
                anyhow::ensure!(
                    self.collections().iter().any(|item| item == collection),
                    "collection {collection:?} is not configured"
                );
                vec![collection.to_string()]
            }
            None => self.collections(),
        };
        let mut pages = Vec::new();
        for collection in collections {
            for (path, markdown) in git.repo_markdown(&collection).await? {
                let title = title_of(&markdown, path.trim_end_matches(".md"));
                let updated_at = header_fields(&markdown)
                    .get("updated")
                    .cloned()
                    .unwrap_or_else(now_iso);
                pages.push(MemoryPage {
                    collection: collection.clone(),
                    path,
                    title,
                    markdown,
                    updated_at,
                    updated_by: "git-import".to_string(),
                });
            }
        }
        self.import_pages(pages, replace).await
    }
}

/// Backend-neutral KB writer used by the MCP layer. Git remains available for compatibility.
#[derive(Clone)]
pub enum KbWriter {
    Git(Box<Writer>),
    Memory(MemoryKb),
}

impl KbWriter {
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
    ) -> Result<Value> {
        match self {
            KbWriter::Git(writer) => {
                writer
                    .kb_new(by, repo, id, title, body, importance, tags, summary, origin)
                    .await
            }
            KbWriter::Memory(writer) => {
                writer
                    .kb_new(by, repo, id, title, body, importance, tags, summary, origin)
                    .await
            }
        }
    }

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
    ) -> Result<Value> {
        match self {
            KbWriter::Git(writer) => {
                writer
                    .kb_update(
                        by,
                        repo,
                        id,
                        title,
                        importance,
                        tags,
                        summary,
                        origin,
                        superseded_by,
                        body,
                        append,
                    )
                    .await
            }
            KbWriter::Memory(writer) => {
                writer
                    .kb_update(
                        by,
                        repo,
                        id,
                        title,
                        importance,
                        tags,
                        summary,
                        origin,
                        superseded_by,
                        body,
                        append,
                    )
                    .await
            }
        }
    }

    pub async fn kb_archive(
        &self,
        by: &str,
        repo: &str,
        id: &str,
        superseded_by: Option<&str>,
    ) -> Result<Value> {
        match self {
            KbWriter::Git(writer) => writer.kb_archive(by, repo, id, superseded_by).await,
            KbWriter::Memory(writer) => writer.kb_archive(by, repo, id, superseded_by).await,
        }
    }
}

fn split_tags(tags: &str) -> Vec<String> {
    tags.split(',')
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty())
        .collect()
}

fn read_snapshot(path: &Path, cipher: &ChaCha20Poly1305) -> Result<Option<Pages>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("read KB snapshot"),
    };
    if bytes.len() <= NONCE_LEN {
        anyhow::bail!("KB snapshot is truncated");
    }
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&bytes[..NONCE_LEN]),
            Payload {
                msg: &bytes[NONCE_LEN..],
                aad: AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("KB snapshot does not decrypt (wrong key or tampering)"))?;
    let snapshot: Snapshot = serde_json::from_slice(&plaintext).context("parse KB snapshot")?;
    if snapshot.version != SNAPSHOT_VERSION {
        anyhow::bail!("unsupported KB snapshot version {}", snapshot.version);
    }
    let mut pages = Pages::new();
    for page in snapshot.pages {
        MemoryKb::validate_location(&page.collection, &page.path)?;
        let collection = pages.entry(page.collection.clone()).or_default();
        if collection.insert(page.path.clone(), page).is_some() {
            anyhow::bail!("duplicate page in KB snapshot");
        }
    }
    Ok(Some(pages))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("KB snapshot has no parent directory")?;
    std::fs::create_dir_all(parent).context("create KB snapshot directory")?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid KB snapshot file name")?;
    let temporary = parent.join(format!(".{file_name}.tmp-{}", rand::random::<u64>()));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .context("create temporary KB snapshot")?;
        std::io::Write::write_all(&mut file, bytes).context("write temporary KB snapshot")?;
        file.sync_all().context("sync temporary KB snapshot")?;
        std::fs::rename(&temporary, path).context("replace KB snapshot")?;
        #[cfg(unix)]
        {
            if let Ok(directory) = std::fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        let mut cfg = Config::with_live(|live| {
            live.write_repos = vec!["acme/kb".into()];
        });
        cfg.git_repos = vec!["acme/kb".into()];
        cfg.git_prefix = "kb".into();
        cfg
    }

    async fn store() -> (MemoryKb, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rm-memory-kb-{}", rand::random::<u64>()));
        let path = dir.join("kb.snapshot");
        let kb = MemoryKb::open(config(), &path, "test-key").await.unwrap();
        (kb, path)
    }

    #[tokio::test]
    async fn encrypted_snapshot_is_immediate_and_roundtrips() {
        let (kb, path) = store().await;
        kb.kb_new(
            "alice",
            "acme/kb",
            "hello",
            "Hello",
            "ordinary body",
            "medium",
            "",
            "",
            "agent-run",
        )
        .await
        .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes
            .windows(b"ordinary body".len())
            .any(|w| w == b"ordinary body"));
        let loaded = MemoryKb::open(config(), &path, "test-key").await.unwrap();
        let page = loaded.get_page("acme/kb", "kb/hello.md").await.unwrap();
        assert!(page.markdown.contains("ordinary body"));
        assert!(MemoryKb::open(config(), &path, "wrong-key").await.is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn update_archive_and_markdown_export_persist() {
        let (kb, path) = store().await;
        kb.kb_new(
            "alice",
            "acme/kb",
            "hello",
            "Hello",
            "first",
            "medium",
            "",
            "",
            "agent-run",
        )
        .await
        .unwrap();
        kb.kb_update(
            "alice",
            "acme/kb",
            "hello",
            None,
            None,
            None,
            None,
            None,
            None,
            Some("second"),
            true,
        )
        .await
        .unwrap();
        kb.kb_archive("alice", "acme/kb", "hello", None)
            .await
            .unwrap();
        let loaded = MemoryKb::open(config(), &path, "test-key").await.unwrap();
        let page = loaded.get_page("acme/kb", "kb/hello.md").await.unwrap();
        assert!(page.title.starts_with("ARCHIVE:"));
        assert!(page.markdown.contains("archive"));
        let exported = loaded.export_markdown(None).await;
        assert_eq!(exported.len(), 1);
        assert!(exported[0].markdown.starts_with("---\ntitle:"));
        assert!(exported[0].markdown.contains("second"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn concurrent_creates_are_serialized() {
        let (kb, path) = store().await;
        let other = kb.clone();
        let (a, b) = tokio::join!(
            kb.kb_new(
                "alice",
                "acme/kb",
                "a",
                "A",
                "a body",
                "medium",
                "",
                "",
                "agent-run"
            ),
            other.kb_new(
                "bob",
                "acme/kb",
                "b",
                "B",
                "b body",
                "medium",
                "",
                "",
                "agent-run"
            ),
        );
        a.unwrap();
        b.unwrap();
        let loaded = MemoryKb::open(config(), &path, "test-key").await.unwrap();
        assert!(loaded.get_page("acme/kb", "kb/a.md").await.is_some());
        assert!(loaded.get_page("acme/kb", "kb/b.md").await.is_some());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn import_is_idempotent_and_conflict_safe() {
        let (kb, path) = store().await;
        let page = MemoryPage {
            collection: "acme/kb".into(),
            path: "kb/hello.md".into(),
            title: "Hello".into(),
            markdown: "---\ntitle: Hello\n---\nordinary body".into(),
            updated_at: now_iso(),
            updated_by: "git-import".into(),
        };
        let first = kb.import_pages(vec![page.clone()], false).await.unwrap();
        assert_eq!(first.imported, 1);
        let second = kb.import_pages(vec![page.clone()], false).await.unwrap();
        assert_eq!(second.skipped, 1);
        let mut changed = page.clone();
        changed.markdown = "---\ntitle: Hello\n---\nchanged body".into();
        assert!(kb.import_pages(vec![changed.clone()], false).await.is_err());
        assert_eq!(
            kb.get_page("acme/kb", "kb/hello.md")
                .await
                .unwrap()
                .markdown,
            page.markdown
        );
        let replaced = kb.import_pages(vec![changed], true).await.unwrap();
        assert_eq!(replaced.replaced, 1);
        let loaded = MemoryKb::open(config(), &path, "test-key").await.unwrap();
        assert!(loaded
            .get_page("acme/kb", "kb/hello.md")
            .await
            .unwrap()
            .markdown
            .contains("changed body"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn tampered_snapshot_is_rejected() {
        let (kb, path) = store().await;
        kb.kb_new(
            "alice",
            "acme/kb",
            "hello",
            "Hello",
            "body",
            "medium",
            "",
            "",
            "agent-run",
        )
        .await
        .unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(MemoryKb::open(config(), &path, "test-key").await.is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
