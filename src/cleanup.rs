//! Deterministic cleanup report: which kb pages are stale by their `updated:` stamp
//! (age-based staleness with zero LLM cost). The LLM consolidation pass (dedup/merge/contradiction
//! fixes via an external endpoint) is phase 2 and deliberately NOT here yet.
//!
//! This report never mutates anything (dry-run by construction), archive candidates go
//! through the ARCHIVE:/superseded-by flow (archive, never delete), and the thresholds
//! are configuration.

use crate::config::Config;
use crate::header::header_fields;
use crate::source::KbSource;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};

pub struct Cleanup {
    git: KbSource,
    cfg: Config,
}

impl Cleanup {
    pub fn new(git: KbSource, cfg: Config) -> Self {
        Cleanup { git, cfg }
    }

    /// Age-based report over every configured repo. Read-only.
    pub async fn report(&self) -> anyhow::Result<Value> {
        let now = Utc::now();
        let mut repos_out = Vec::new();
        for repo in &self.cfg.git_repos {
            let docs = self.git.repo_docs(repo).await?;
            let mut stale = Vec::new();
            let mut archive_candidates = Vec::new();
            let mut unknown = 0usize;
            for doc in &docs {
                // `updated:` lives in the header bullets of kb pages.
                let head_text: String = doc.text.chars().take(2000).collect();
                let fields = header_fields(&head_text);
                let updated = fields.get("updated").cloned();
                let Some(updated) = updated else {
                    unknown += 1;
                    continue;
                };
                let Ok(ts) = DateTime::parse_from_rfc3339(&updated) else {
                    unknown += 1;
                    continue;
                };
                let age_days = (now - ts.with_timezone(&Utc)).num_days();
                let entry = json!({
                    "id": doc.id,
                    "title": doc.title,
                    "updated": updated,
                    "age_days": age_days,
                });
                if age_days > self.cfg.cleanup_archive_days as i64 {
                    archive_candidates.push(entry);
                } else if age_days > self.cfg.cleanup_stale_days as i64 {
                    stale.push(entry);
                }
            }
            repos_out.push(json!({
                "repo": repo,
                "pages": docs.len(),
                "stale": stale,
                "archive_candidates": archive_candidates,
                "unknown_updated": unknown,
            }));
        }
        Ok(json!({
            "generated": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "stale_after_days": self.cfg.cleanup_stale_days,
            "archive_after_days": self.cfg.cleanup_archive_days,
            "note": "deterministic pass only; no page is mutated. Archive candidates should go through kb_archive (ARCHIVE: title + archive tag + superseded-by), never delete.",
            "repos": repos_out,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_parse_shape() {
        // The header stamps the kb CLI writes look like this; make sure chrono accepts them.
        let ts = DateTime::parse_from_rfc3339("2026-12-07T23:59:59+01:00").unwrap();
        assert_eq!(
            ts.with_timezone(&Utc).format("%Y-%m-%d").to_string(),
            "2026-12-07"
        );
    }
}
