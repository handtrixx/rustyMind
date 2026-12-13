//! Redis (RediSearch) vector index: schema, upsert/delete, KNN and text search.
//! Redis 8 ships the query engine in core (plain `redis:8` works), so FT.* commands
//! need no module image.

use crate::config::Config;
use crate::git::Doc;
use crate::header::{header_fields, to_index_fields};
use anyhow::Context;
use redis::aio::MultiplexedConnection;
use redis::{Client, Value as RValue};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

const DOC_META: &str = "meta:doc:";
const SCHEMA_KEY: &str = "meta:schema";
/// Bump when the header meta shape changes (sidecar parity: "2").
const HDR_VERSION: &str = "2";

/// redis-rs 0.32 `Cmd::arg` takes &mut self; this keeps call sites chain-readable.
macro_rules! cmd {
    ($name:expr $(, $arg:expr)* $(,)?) => {{
        let mut c = redis::cmd($name);
        $( c.arg($arg); )*
        c
    }};
}

#[derive(Clone)]
pub struct Store {
    client: Client,
    cfg: Config,
    /// Redis 8 single-node: one multiplexed connection is enough and avoids pool churn. It is
    /// replaced when it breaks (see `exec`): a connection made at start does not survive a Redis
    /// restart, a network blip or a server-side client kill, and without a replacement every
    /// indexing and search call would fail until the service was restarted.
    conn: Arc<Mutex<MultiplexedConnection>>,
}

#[derive(Debug, Clone)]
pub struct Row {
    pub id: String,
    pub doc: String,
    pub title: String,
    pub heading: String,
    pub body: String,
    pub coll: String,
    pub url: String,
    /// Raw per-chunk score from RediSearch (read by the store tests;
    /// fusion ranks by RRF, not by this).
    #[allow(dead_code)]
    pub score: f64,
}

fn importance_rank(name: &str) -> i64 {
    match name {
        "low" => 0,
        "medium" => 1,
        "high" => 2,
        "critical" => 3,
        _ => 1,
    }
}

impl Store {
    pub async fn connect(cfg: &Config) -> anyhow::Result<Self> {
        let client = Client::open(cfg.redis_url.clone())?;
        let conn = client.get_multiplexed_async_connection().await?;
        Ok(Store {
            client,
            cfg: cfg.clone(),
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn schema_id(&self) -> String {
        self.cfg.schema_id()
    }

    async fn exec(&self, cmd: redis::Cmd) -> anyhow::Result<RValue> {
        let mut conn = self.conn.lock().await;
        match cmd.query_async::<RValue>(&mut *conn).await {
            Ok(v) => Ok(v),
            Err(e) if e.is_connection_dropped() || e.is_io_error() || e.is_connection_refusal() => {
                tracing::warn!("redis connection lost ({e}); reconnecting");
                *conn = self.client.get_multiplexed_async_connection().await?;
                cmd.query_async::<RValue>(&mut *conn)
                    .await
                    .map_err(Into::into)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Create the index if needed. Returns true if everything was reset (full re-index needed).
    pub async fn ensure_index(&self) -> anyhow::Result<bool> {
        let current = self.exec(cmd!("GET", SCHEMA_KEY)).await?;
        let exists = match self.exec(cmd!("FT.INFO", self.cfg.index)).await {
            Ok(_) => true,
            Err(e) => {
                let msg = format!("{e:#}").to_lowercase();
                // RediSearch module says "no such index"; Redis 8 core (what we run)
                // says "SEARCH_INDEX_NOT_FOUND: Index not found: <name>".
                if msg.contains("no such index") || msg.contains("index not found") {
                    false
                } else {
                    return Err(e);
                }
            }
        };
        let current_str = match &current {
            RValue::BulkString(b) => Some(String::from_utf8_lossy(b).to_string()),
            _ => None,
        };
        if exists && current_str.as_deref() == Some(self.schema_id().as_str()) {
            return Ok(false);
        }
        if exists {
            let _ = self.exec(cmd!("FT.DROPINDEX", self.cfg.index, "DD")).await;
        }
        // Drop stale doc meta so a schema change cannot mix old header shapes.
        for key in self.scan_keys(&format!("{}*", DOC_META)).await? {
            let _ = self.exec(cmd!("DEL", key)).await;
        }
        self.exec(cmd!(
            "FT.CREATE",
            self.cfg.index,
            "ON",
            "HASH",
            "PREFIX",
            "1",
            self.cfg.prefix,
            "SCHEMA",
            "doc",
            "TAG",
            "coll",
            "TAG",
            "title",
            "TEXT",
            "heading",
            "TEXT",
            "body",
            "TEXT",
            "vec",
            "VECTOR",
            "HNSW",
            "6",
            "TYPE",
            "FLOAT32",
            "DIM",
            self.cfg.embed_dim.to_string(),
            "DISTANCE_METRIC",
            "COSINE"
        ))
        .await
        .context("FT.CREATE")?;
        self.exec(cmd!("SET", SCHEMA_KEY, self.schema_id())).await?;
        Ok(true)
    }

    async fn scan_keys(&self, pattern: &str) -> anyhow::Result<Vec<String>> {
        let mut cursor = "0".to_string();
        let mut out = Vec::new();
        loop {
            let res = self
                .exec(cmd!("SCAN", &cursor, "MATCH", pattern, "COUNT", "500"))
                .await?;
            let RValue::Array(items) = res else {
                break;
            };
            if items.len() < 2 {
                break;
            }
            cursor = match &items[0] {
                RValue::BulkString(b) => String::from_utf8_lossy(b).to_string(),
                other => anyhow::bail!("unexpected SCAN cursor: {other:?}"),
            };
            if let RValue::Array(keys) = &items[1] {
                for k in keys {
                    if let RValue::BulkString(b) = k {
                        out.push(String::from_utf8_lossy(b).to_string());
                    }
                }
            }
            if cursor == "0" {
                break;
            }
        }
        Ok(out)
    }

    /// doc id -> updatedAt that is currently indexed.
    pub async fn known_documents(&self) -> anyhow::Result<HashMap<String, String>> {
        let mut out = HashMap::new();
        for key in self.scan_keys(&format!("{}*", DOC_META)).await? {
            let id = key.trim_start_matches(DOC_META).to_string();
            let res = self.exec(cmd!("HGET", &key, "updated")).await?;
            let updated = match res {
                RValue::BulkString(b) => String::from_utf8_lossy(&b).to_string(),
                _ => String::new(),
            };
            out.insert(id, updated);
        }
        Ok(out)
    }

    pub async fn delete_document(&self, doc_id: &str) -> anyhow::Result<()> {
        let meta_key = format!("{}{}", DOC_META, doc_id);
        let res = self.exec(cmd!("HGET", &meta_key, "chunks")).await?;
        let count: usize = match res {
            RValue::BulkString(b) => String::from_utf8_lossy(&b).parse().unwrap_or(0),
            _ => 0,
        };
        let mut cmd = redis::cmd("DEL");
        for i in 0..count {
            cmd.arg(format!("{}{}:{}", self.cfg.prefix, doc_id, i));
        }
        cmd.arg(&meta_key);
        self.exec(cmd).await?;
        Ok(())
    }

    /// Replace all chunks of a document. chunks = [(heading, body, vector_blob)].
    pub async fn upsert_document(
        &self,
        doc: &Doc,
        coll: &str,
        chunks: &[(String, String, Vec<u8>)],
    ) -> anyhow::Result<()> {
        self.delete_document(&doc.id).await?;
        for (i, (heading, body, blob)) in chunks.iter().enumerate() {
            let key = format!("{}{}:{}", self.cfg.prefix, doc.id, i);
            self.exec(cmd!(
                "HSET",
                &key,
                "doc",
                &doc.id,
                "coll",
                coll,
                "title",
                &doc.title,
                "heading",
                heading,
                "body",
                body,
                "url",
                &doc.url,
                "vec",
                blob.clone()
            ))
            .await?;
        }
        self.exec(cmd!(
            "HSET",
            format!("{}{}", DOC_META, doc.id),
            "updated",
            &doc.updated_at,
            "chunks",
            chunks.len().to_string()
        ))
        .await?;
        self.set_header_meta(doc, coll).await
    }

    /// The document id (`git:<repo>:<path>`) whose indexed header carries `kbid`.
    /// Linear over the doc-meta keys (a few hundred HGETs, milliseconds); the write
    /// path uses it to resolve pages whose kb-id differs from their file stem.
    pub async fn find_doc_id_by_kbid(&self, kbid: &str) -> anyhow::Result<Option<String>> {
        for key in self.scan_keys(&format!("{}*", DOC_META)).await? {
            let res = self.exec(cmd!("HGET", &key, "kbid")).await?;
            if let RValue::BulkString(b) = res {
                if String::from_utf8_lossy(&b) == kbid {
                    return Ok(Some(key.trim_start_matches(DOC_META).to_string()));
                }
            }
        }
        Ok(None)
    }

    /// Store the memory header (kb-id, importance, tags, summary, superseded-by, origin)
    /// next to the index state. Same parse as the kb CLI, so per-line and one-line
    /// headers both work.
    pub async fn set_header_meta(&self, doc: &Doc, coll: &str) -> anyhow::Result<()> {
        let head_text: String = doc.text.chars().take(1500).collect();
        let fields = header_fields(&head_text);
        let mut map = to_index_fields(&fields);
        map.insert("title".into(), doc.title.clone());
        map.insert("url".into(), doc.url.clone());
        map.insert("coll".into(), coll.to_string());
        map.insert("hdrv".into(), HDR_VERSION.into());
        let mut cmd = redis::cmd("HSET");
        cmd.arg(format!("{}{}", DOC_META, doc.id));
        for (k, v) in map {
            cmd.arg(k);
            cmd.arg(v);
        }
        self.exec(cmd).await?;
        Ok(())
    }

    /// The stored header-meta version of one document ("hdrv"), for the indexer's
    /// cheap refresh pass.
    pub async fn header_version(&self, meta_key: &str) -> anyhow::Result<String> {
        let res = self.exec(cmd!("HGET", meta_key, "hdrv")).await?;
        Ok(match res {
            RValue::BulkString(b) => String::from_utf8_lossy(&b).to_string(),
            _ => String::new(),
        })
    }

    /// Header fields stored for an indexed document.
    pub async fn doc_meta(
        &self,
        doc_id: &str,
        title: &str,
    ) -> anyhow::Result<HashMap<String, String>> {
        let res = self
            .exec(cmd!("HGETALL", format!("{}{}", DOC_META, doc_id)))
            .await?;
        let mut m = hash_to_map(&res);
        if m.get("title").map(|t| t.is_empty()).unwrap_or(true) {
            m.insert("title".into(), title.to_string());
        }
        Ok(m)
    }

    /// Pages that carry a kb-id header, filtered by importance and tag, most important
    /// first. Archived (superseded) pages are hidden unless include_archived.
    pub async fn list_memories(
        &self,
        min_importance: &str,
        tag: &str,
        include_archived: bool,
    ) -> anyhow::Result<Vec<serde_json::Value>> {
        let floor = importance_rank(min_importance);
        let mut out = Vec::new();
        for key in self.scan_keys(&format!("{}*", DOC_META)).await? {
            let res = self.exec(cmd!("HGETALL", &key)).await?;
            let m = hash_to_map(&res);
            let kbid = m.get("kbid").cloned().unwrap_or_default();
            if kbid.is_empty() {
                continue;
            }
            if !include_archived && is_archived(&m) {
                continue;
            }
            let imp = m
                .get("importance")
                .cloned()
                .unwrap_or_else(|| "medium".into());
            let tags: Vec<String> = m
                .get("tags")
                .map(|t| {
                    t.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if importance_rank(&imp) < floor || (!tag.is_empty() && !tags.iter().any(|t| t == tag))
            {
                continue;
            }
            let mut item = serde_json::json!({
                "id": kbid,
                "importance": imp,
                "tags": tags,
                "title": m.get("title").cloned().unwrap_or_default(),
                "summary": m.get("summary").cloned().unwrap_or_default(),
                "url": m.get("url").cloned().unwrap_or_default(),
                "collection": m.get("coll").cloned().unwrap_or_default(),
            });
            if let Some(sup) = m.get("superseded") {
                item["superseded_by"] = serde_json::Value::String(sup.clone());
            }
            out.push(item);
        }
        out.sort_by(|a, b| {
            let ia = importance_rank(a["importance"].as_str().unwrap_or("medium"));
            let ib = importance_rank(b["importance"].as_str().unwrap_or("medium"));
            ib.cmp(&ia).then_with(|| {
                a["id"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["id"].as_str().unwrap_or(""))
            })
        });
        Ok(out)
    }

    /// Nearest chunks by cosine distance (lower score = closer).
    pub async fn knn(&self, blob: &[u8], k: usize, collection: &str) -> anyhow::Result<Vec<Row>> {
        let query = format!("{}=>[KNN {} @vec $B AS s]", coll_filter(collection), k);
        let res = self
            .exec(cmd!(
                "FT.SEARCH",
                self.cfg.index,
                &query,
                "PARAMS",
                "2",
                "B",
                blob.to_vec(),
                "SORTBY",
                "s",
                "RETURN",
                "7",
                "doc",
                "title",
                "heading",
                "body",
                "coll",
                "url",
                "s",
                "LIMIT",
                "0",
                k.to_string(),
                "DIALECT",
                "2"
            ))
            .await?;
        rows_from_search(&res)
    }

    /// BM25 over title/heading/body; any query word may match (OR).
    pub async fn text_search(
        &self,
        query: &str,
        k: usize,
        collection: &str,
    ) -> anyhow::Result<Vec<Row>> {
        let words: Vec<String> = {
            let re = regex::Regex::new(r"\w{2,}").unwrap();
            let mut seen = Vec::new();
            for m in re.find_iter(query) {
                let w = m.as_str().to_lowercase();
                if !seen.contains(&w) {
                    seen.push(w);
                }
                if seen.len() == 12 {
                    break;
                }
            }
            seen
        };
        if words.is_empty() {
            return Ok(vec![]);
        }
        let terms = words.join("|");
        let base = if collection.is_empty() {
            String::new()
        } else {
            format!("({}) ", coll_filter(collection))
        };
        let res = self
            .exec(cmd!(
                "FT.SEARCH",
                self.cfg.index,
                format!("{base}@title|heading|body:({terms})"),
                "SCORER",
                "BM25",
                "RETURN",
                "6",
                "doc",
                "title",
                "heading",
                "body",
                "coll",
                "url",
                "LIMIT",
                "0",
                k.to_string(),
                "DIALECT",
                "2"
            ))
            .await?;
        rows_from_search(&res)
    }

    /// Indexed chunk count (FT.INFO num_docs).
    pub async fn index_num_docs(&self) -> anyhow::Result<i64> {
        let res = self.exec(cmd!("FT.INFO", self.cfg.index)).await?;
        Ok(ft_info_get_i64(&res, "num_docs"))
    }
}

/// Superseded memory pages: `ARCHIVE:` title, an `archive`/`archived` tag, or a
/// superseded-by pointer. Hidden from search/list by default.
pub fn is_archived(fields: &HashMap<String, String>) -> bool {
    let tags: Vec<String> = fields
        .get("tags")
        .map(|t| {
            t.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    fields
        .get("title")
        .map(|t| t.starts_with("ARCHIVE:"))
        .unwrap_or(false)
        || tags.iter().any(|t| t.starts_with("archiv"))
        || fields
            .get("superseded")
            .map(|s| !s.is_empty())
            .unwrap_or(false)
}

fn hash_to_map(res: &RValue) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let RValue::Array(items) = res {
        let mut it = items.iter();
        while let (Some(k), Some(v)) = (it.next(), it.next()) {
            if let (RValue::BulkString(kb), RValue::BulkString(vb)) = (k, v) {
                m.insert(
                    String::from_utf8_lossy(kb).to_string(),
                    String::from_utf8_lossy(vb).to_string(),
                );
            }
        }
    }
    m
}

fn ft_info_get_i64(res: &RValue, field: &str) -> i64 {
    // FT.INFO is a flat [key, value, key, value, ...] array. Values are integer
    // replies on Redis 8 core (`num_docs`) and bulk strings on the RediSearch
    // module, so accept both (the Redis 8 case silently reported 0 before).
    if let RValue::Array(items) = res {
        let mut it = items.iter();
        while let (Some(k), Some(v)) = (it.next(), it.next()) {
            let name = match k {
                RValue::BulkString(kb) => String::from_utf8_lossy(kb).to_string(),
                RValue::SimpleString(ks) => ks.clone(),
                _ => continue,
            };
            if name != field {
                continue;
            }
            return match v {
                RValue::Int(n) => *n,
                RValue::BulkString(vb) => String::from_utf8_lossy(vb).parse().unwrap_or(0),
                RValue::SimpleString(vs) => vs.parse().unwrap_or(0),
                _ => 0,
            };
        }
    }
    0
}

/// FT.SEARCH response -> rows. RESP2 shape: [total, key, [f, v, ...], ...].
fn rows_from_search(res: &RValue) -> anyhow::Result<Vec<Row>> {
    let RValue::Array(items) = res else {
        anyhow::bail!("unexpected FT.SEARCH response");
    };
    let mut out = Vec::new();
    let mut it = items.iter().skip(1); // skip total
    while let Some(key_v) = it.next() {
        let RValue::BulkString(key) = key_v else {
            continue;
        };
        let key = String::from_utf8_lossy(key).to_string();
        let fields = it.next();
        let mut m: HashMap<String, String> = HashMap::new();
        if let Some(RValue::Array(pairs)) = fields {
            let mut fit = pairs.iter();
            while let (Some(k), Some(v)) = (fit.next(), fit.next()) {
                if let (RValue::BulkString(kb), RValue::BulkString(vb)) = (k, v) {
                    m.insert(
                        String::from_utf8_lossy(kb).to_string(),
                        String::from_utf8_lossy(vb).to_string(),
                    );
                }
            }
        }
        out.push(Row {
            // Chunk-level key (parity with the sidecar's item[b"id"]): fusion keys on
            // this, document-level "best chunk" selection keys on `doc`.
            id: key,
            doc: m.get("doc").cloned().unwrap_or_default(),
            title: m.get("title").cloned().unwrap_or_default(),
            heading: m.get("heading").cloned().unwrap_or_default(),
            body: m.get("body").cloned().unwrap_or_default(),
            coll: m.get("coll").cloned().unwrap_or_default(),
            url: m.get("url").cloned().unwrap_or_default(),
            score: m.get("s").and_then(|s| s.parse().ok()).unwrap_or(0.0),
        });
    }
    Ok(out)
}

/// TAG filter with the sidecar's escaping: every non-word char gets a backslash.
pub fn coll_filter(collection: &str) -> String {
    if collection.is_empty() {
        return "*".to_string();
    }
    let mut escaped = String::new();
    for c in collection.chars() {
        if c.is_alphanumeric() || c == '_' {
            escaped.push(c);
        } else {
            escaped.push('\\');
            escaped.push(c);
        }
    }
    format!("@coll:{{{escaped}}}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn ft_info_value_shapes() {
        let info = RValue::Array(vec![
            RValue::BulkString(b"index_name".to_vec()),
            RValue::BulkString(b"idx:kb".to_vec()),
            RValue::BulkString(b"num_docs".to_vec()),
            RValue::Int(2118),
            RValue::BulkString(b"num_records".to_vec()),
            RValue::BulkString(b"294760".to_vec()),
        ]);
        assert_eq!(
            ft_info_get_i64(&info, "num_docs"),
            2118,
            "integer reply (Redis 8)"
        );
        assert_eq!(
            ft_info_get_i64(&info, "num_records"),
            294760,
            "bulk string (module)"
        );
        assert_eq!(ft_info_get_i64(&info, "missing"), 0);
    }

    use super::*;

    #[test]
    fn archived_detection() {
        let mut f = HashMap::new();
        f.insert("title".to_string(), "ARCHIVE: old page".to_string());
        assert!(is_archived(&f));
        let mut f2 = HashMap::new();
        f2.insert("tags".to_string(), "alpha, archive".to_string());
        assert!(is_archived(&f2));
        let mut f3 = HashMap::new();
        f3.insert("superseded".to_string(), "new-page".to_string());
        assert!(is_archived(&f3));
        let f4 = HashMap::new();
        assert!(!is_archived(&f4));
    }

    #[test]
    fn coll_filter_escapes() {
        assert_eq!(coll_filter(""), "*");
        assert_eq!(coll_filter("acme/kb-main"), r"@coll:{acme\/kb\-main}");
    }

    #[test]
    fn search_response_parsing() {
        let bulk = |s: &str| RValue::BulkString(s.as_bytes().to_vec());
        let res = RValue::Array(vec![
            RValue::Int(1),
            bulk("kb:git:a/b:kb/x.md:0"),
            RValue::Array(vec![
                bulk("doc"),
                bulk("git:a/b:kb/x.md"),
                bulk("title"),
                bulk("X"),
                bulk("heading"),
                bulk("H"),
                bulk("body"),
                bulk("B"),
                bulk("coll"),
                bulk("a/b"),
                bulk("url"),
                bulk("http://u"),
                bulk("s"),
                bulk("0.42"),
            ]),
        ]);
        let rows = rows_from_search(&res).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "kb:git:a/b:kb/x.md:0");
        assert_eq!(rows[0].doc, "git:a/b:kb/x.md");
        assert!((rows[0].score - 0.42).abs() < 1e-9);
    }

    #[test]
    fn ft_info_field_lookup() {
        let bulk = |s: &str| RValue::BulkString(s.as_bytes().to_vec());
        let res = RValue::Array(vec![bulk("num_docs"), bulk("17")]);
        assert_eq!(ft_info_get_i64(&res, "num_docs"), 17);
        assert_eq!(ft_info_get_i64(&res, "missing"), 0);
    }
}
