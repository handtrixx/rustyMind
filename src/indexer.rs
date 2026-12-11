//! Sync knowledge-base git repos into the Redis vector index (incremental by content
//! hash).

use crate::chunker::chunk_document;
use crate::config::Config;
use crate::embed::Embedder;
use crate::git::{Doc, Git};
use crate::store::Store;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Default)]
pub struct IndexerStatus {
    pub last_sync: Option<String>,
    pub last_error: Option<String>,
    pub documents: usize,
    pub changed: usize,
    pub removed: usize,
}

pub struct Indexer {
    store: Store,
    git: Git,
    embedder: Embedder,
    cfg: Config,
    status: Mutex<IndexerStatus>,
}

impl Indexer {
    pub fn new(store: Store, git: Git, embedder: Embedder, cfg: Config) -> Self {
        Indexer {
            store,
            git,
            embedder,
            cfg,
            status: Mutex::new(IndexerStatus::default()),
        }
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
