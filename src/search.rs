//! Hybrid search: vector KNN + BM25 text, merged by reciprocal rank fusion, grouped
//! per document.

use crate::config::Config;
use crate::embed::Embedder;
use crate::store::{is_archived, Store};
use serde_json::{json, Value};

const RRF_K: f64 = 60.0;
const SNIPPET_CHARS: usize = 400;

#[derive(Clone)]
pub struct Searcher {
    store: Store,
    embedder: Embedder,
    cfg: Config,
}

impl Searcher {
    pub fn new(store: Store, embedder: Embedder, cfg: Config) -> Self {
        Searcher {
            store,
            embedder,
            cfg,
        }
    }

    /// Return up to `limit` documents (best chunk per document) and the count of
    /// archived hits dropped. Archived/superseded pages are hidden by default;
    /// include_archived brings them back.
    pub async fn search(
        &self,
        query: &str,
        collection: &str,
        limit: i64,
        include_archived: bool,
    ) -> anyhow::Result<(Vec<Value>, usize)> {
        let limit = limit.clamp(1, 20) as usize;
        let pool = (limit * 4).max(20);
        let qvec = self
            .embedder
            .embed(&[Embedder::query_prompt(query)])
            .await?
            .into_iter()
            .next()
            .context("embedding server returned no vector")?;
        let blob = Embedder::to_blob(&qvec);

        let vec_rows = self.store.knn(&blob, pool, collection).await?;
        let txt_rows = self.store.text_search(query, pool, collection).await?;

        // Reciprocal rank fusion, best chunk per document.
        let mut fused: Vec<Fused> = Vec::new();
        for (source, rows, weight) in [
            ("vector", &vec_rows, 1.0f64),
            ("text", &txt_rows, self.cfg.text_weight as f64),
        ] {
            for (rank, row) in rows.iter().enumerate() {
                match fused.iter_mut().find(|e| e.chunk_id == row.id) {
                    Some(entry) => {
                        entry.rrf += weight / (RRF_K + rank as f64 + 1.0);
                        if !entry.via.iter().any(|v| v == source) {
                            entry.via.push(source.to_string());
                        }
                    }
                    None => fused.push(Fused {
                        chunk_id: row.id.clone(),
                        row: row.clone(),
                        rrf: weight / (RRF_K + rank as f64 + 1.0),
                        via: vec![source.to_string()],
                    }),
                }
            }
        }
        fused.sort_by(|a, b| {
            b.rrf
                .partial_cmp(&a.rrf)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let mut best: Vec<&Fused> = Vec::new();
        let mut seen_docs: Vec<String> = Vec::new();
        for entry in &fused {
            if !seen_docs.contains(&entry.row.doc) {
                seen_docs.push(entry.row.doc.clone());
                best.push(entry);
            }
        }

        let mut out = Vec::new();
        let mut hidden = 0usize;
        for entry in best {
            let meta = self
                .store
                .doc_meta(&entry.row.doc, &entry.row.title)
                .await?;
            if !include_archived && is_archived(&meta) {
                hidden += 1;
                continue;
            }
            let mut via = entry.via.clone();
            via.sort();
            out.push(json!({
                "id": entry.row.doc,
                "title": entry.row.title,
                "collection": entry.row.coll,
                "heading": entry.row.heading,
                "url": entry.row.url,
                "snippet": snippet(&entry.row.body),
                "score": (entry.rrf * 10000.0).round() / 10000.0,
                "matched_by": via,
            }));
            if out.len() == limit {
                break;
            }
        }
        Ok((out, hidden))
    }
}

struct Fused {
    chunk_id: String,
    row: crate::store::Row,
    rrf: f64,
    via: Vec<String>,
}

fn snippet(body: &str) -> String {
    let mut collapsed = String::with_capacity(body.len());
    let mut in_ws = false;
    for c in body.chars() {
        if c.is_whitespace() {
            if !in_ws && !collapsed.is_empty() {
                collapsed.push(' ');
            }
            in_ws = true;
        } else {
            collapsed.push(c);
            in_ws = false;
        }
    }
    if collapsed.chars().count() <= SNIPPET_CHARS {
        collapsed.to_string()
    } else {
        let cut: String = collapsed.chars().take(SNIPPET_CHARS).collect();
        format!("{}...", cut.trim_end())
    }
}

use anyhow::Context;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_collapses_and_truncates() {
        assert_eq!(snippet("a\n  b\tc"), "a b c");
        let long = "x".repeat(500);
        let s = snippet(&long);
        assert_eq!(s.chars().count(), SNIPPET_CHARS + 3);
        assert!(s.ends_with("..."));
    }

    #[test]
    fn rrf_fusion_order() {
        // Pure fusion math check: a chunk found by both lists at top ranks must win
        // over a vector-only hit ranked below it.
        let k = RRF_K;
        let both = 1.0 / (k + 0.0 + 1.0) + 0.1 / (k + 0.0 + 1.0);
        let vec_only = 1.0 / (k + 1.0 + 1.0);
        assert!(both > vec_only);
    }
}
