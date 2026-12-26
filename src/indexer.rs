//! Sync knowledge-base git repos into the Redis vector index (incremental by content
//! hash).

use crate::chunker::chunk_document;
use crate::config::Config;
use crate::embed::Embedder;
use crate::git::Doc;
use crate::source::KbSource;
use crate::store::Store;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
pub struct IndexerStatus {
    pub last_sync: Option<String>,
    pub last_error: Option<String>,
    pub documents: usize,
    pub changed: usize,
    pub removed: usize,
}

/// A page kept in memory from the last sync, for `kb_grep` (a regex scan needs the
/// text, and the sync already holds it).
#[derive(Clone)]
pub struct PageText {
    pub id: String,
    pub coll: String,
    pub title: String,
    pub text: String,
}

pub struct Indexer {
    store: Store,
    git: KbSource,
    embedder: Embedder,
    cfg: Config,
    status: Mutex<IndexerStatus>,
    pages: Mutex<Arc<Vec<PageText>>>,
}

impl Indexer {
    pub fn new(store: Store, git: KbSource, embedder: Embedder, cfg: Config) -> Self {
        Indexer {
            store,
            git,
            embedder,
            cfg,
            status: Mutex::new(IndexerStatus::default()),
            pages: Mutex::new(Arc::new(Vec::new())),
        }
    }

    /// The pages of the last completed sync (cheap to clone: an Arc).
    pub fn pages(&self) -> Arc<Vec<PageText>> {
        self.pages.lock().unwrap().clone()
    }

    pub fn status_snapshot(&self) -> Value {
        let s = self.status.lock().unwrap();
        json!({
            "last_sync": s.last_sync,
            "last_error": s.last_error,
            "documents": s.documents,
            "changed": s.changed,
            "removed": s.removed,
        })
    }

    /// One sync pass. Safe to call repeatedly; serialised by the single runner task.
    pub async fn sync_once(&self) -> anyhow::Result<Value> {
        if self.store.ensure_index().await? {
            tracing::info!("schema changed or index missing: full re-index");
        }
        let docs = self.git.list_docs().await?;
        let known = self.store.known_documents().await?;

        let changed: Vec<&Doc> = docs
            .iter()
            .filter(|d| known.get(&d.id).map(|s| s != &d.updated_at).unwrap_or(true))
            .collect();
        let current_ids: HashSet<String> = docs.iter().map(|d| d.id.clone()).collect();
        let removed: Vec<String> = known
            .keys()
            .filter(|id| !current_ids.contains(*id))
            .cloned()
            .collect();

        for doc_id in &removed {
            self.store.delete_document(doc_id).await?;
        }

        for doc in &changed {
            let chunks = chunk_document(&doc.text, self.cfg.max_chunk_chars);
            let texts: Vec<String> = chunks
                .iter()
                .map(|(_h, c)| Embedder::doc_prompt(&doc.title, c))
                .collect();
            let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(texts.len());
            for batch in texts.chunks(self.cfg.embed_batch.max(1)) {
                let vecs = self.embedder.embed(batch).await?;
                blobs.extend(vecs.iter().map(|v| Embedder::to_blob(v)));
            }
            let prepared: Vec<(String, String, Vec<u8>)> = chunks
                .into_iter()
                .zip(blobs)
                .map(|((h, c), b)| (h, c, b))
                .collect();
            self.store
                .upsert_document(doc, &doc.coll, &prepared)
                .await?;
            tracing::info!("indexed {} ({} chunks)", doc.title, prepared.len());
        }

        // Refresh header meta for docs whose stored version is older than the current
        // one (changed docs got it in upsert). Cheap: no re-embedding.
        let changed_ids: HashSet<String> = changed.iter().map(|d| d.id.clone()).collect();
        for doc in &docs {
            if changed_ids.contains(&doc.id) {
                continue;
            }
            let meta_key = format!("meta:doc:{}", doc.id);
            let hdrv = self
                .store
                .header_version(&meta_key)
                .await
                .unwrap_or_default();
            if hdrv != "2" {
                self.store.set_header_meta(doc, &doc.coll).await?;
            }
        }

        *self.pages.lock().unwrap() = Arc::new(
            docs.iter()
                .map(|d| PageText {
                    id: d.id.clone(),
                    coll: d.coll.clone(),
                    title: d.title.clone(),
                    text: d.text.clone(),
                })
                .collect(),
        );

        let result = json!({
            "documents": docs.len(),
            "changed": changed.len(),
            "removed": removed.len(),
        });
        {
            let mut s = self.status.lock().unwrap();
            s.last_sync =
                Some(chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            s.last_error = None;
            s.documents = docs.len();
            s.changed = changed.len();
            s.removed = removed.len();
        }
        Ok(result)
    }

    /// Run the sync loop forever; errors surface via status_snapshot, never kill the loop.
    pub async fn run(self: std::sync::Arc<Self>) -> ! {
        loop {
            match self.sync_once().await {
                Ok(_) => {}
                Err(e) => {
                    tracing::error!("sync failed: {e:#}");
                    self.status.lock().unwrap().last_error = Some(format!("{e:#}"));
                }
            }
            tokio::time::sleep(Duration::from_secs(self.cfg.poll_seconds.max(5))).await;
        }
    }
}

/// One match of a regex scan.
#[derive(Debug, Clone, PartialEq)]
pub struct GrepHit {
    pub id: String,
    pub title: String,
    pub line: usize,
    pub text: String,
}

/// Regex scan over page text. Pure and bounded: the pattern size is capped (the regex
/// crate has no backtracking, so a hostile pattern cannot blow up the run time), the
/// number of matches is capped, and long lines are cut.
pub fn grep_pages(
    pages: &[PageText],
    pattern: &str,
    ignore_case: bool,
    max_matches: usize,
    allow: &dyn Fn(&PageText) -> bool,
) -> Result<(Vec<GrepHit>, bool), String> {
    if pattern.is_empty() || pattern.len() > 500 {
        return Err("pattern must be 1-500 characters".into());
    }
    let re = regex::RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| format!("invalid pattern: {e}"))?;
    let mut hits = Vec::new();
    for page in pages.iter().filter(|p| allow(p)) {
        for (i, line) in page.text.lines().enumerate() {
            if re.is_match(line) {
                if hits.len() >= max_matches {
                    return Ok((hits, true));
                }
                hits.push(GrepHit {
                    id: page.id.clone(),
                    title: page.title.clone(),
                    line: i + 1,
                    text: line.chars().take(300).collect(),
                });
            }
        }
    }
    Ok((hits, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(id: &str, coll: &str, text: &str) -> PageText {
        PageText {
            id: id.into(),
            coll: coll.into(),
            title: id.into(),
            text: text.into(),
        }
    }

    #[test]
    fn grep_finds_lines_with_numbers_and_respects_scope() {
        let pages = vec![
            page("a", "acme/kb-main", "one\nrotate the Password\nthree"),
            page("b", "acme/kb-team", "password here too"),
        ];
        let (hits, trunc) =
            grep_pages(&pages, "password", true, 10, &|p| p.coll == "acme/kb-main").unwrap();
        assert!(!trunc);
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].id.as_str(), hits[0].line), ("a", 2));
        let (hits, _) = grep_pages(&pages, "password", false, 10, &|_| true).unwrap();
        assert_eq!(
            hits.len(),
            1,
            "case-sensitive matches only the lowercase line"
        );
    }

    #[test]
    fn grep_is_bounded() {
        let many = "x\n".repeat(50);
        let pages = vec![page("a", "c", &many)];
        let (hits, trunc) = grep_pages(&pages, "x", false, 5, &|_| true).unwrap();
        assert_eq!((hits.len(), trunc), (5, true));
        assert!(grep_pages(&pages, "", false, 5, &|_| true).is_err());
        assert!(grep_pages(&pages, &"a".repeat(501), false, 5, &|_| true).is_err());
        assert!(grep_pages(&pages, "(unclosed", false, 5, &|_| true).is_err());
        // a pathological pattern still terminates (no backtracking engine)
        let long = vec![page("a", "c", &"a".repeat(20000))];
        assert!(grep_pages(&long, "(a+)+$", false, 5, &|_| true).is_ok());
    }
}
