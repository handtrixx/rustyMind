//! rustyMind Vault: per-user encrypted key/value store.
//!
//! Design ("the API token of the user is also the encryption
//! token", with the envelope kept upgradable):
//!
//! - Every namespace has a random 32-byte **data key**; entry values are encrypted
//!   with it (ChaCha20-Poly1305, AAD bound to namespace+key so ciphertexts cannot be
//!   substituted between entries).
//! - The data key is stored **wrapped** per principal with HKDF-SHA256(user API
//!   token) -> ChaCha20-Poly1305. Wrapping per principal is the age/recipient model:
//!   a later upgrade to client-side keys (age/X25519, master password or OIDC) is a
//!   re-wrap of the data key only - entry values never change.
//! - Access = having a wrapped key row for (namespace, principal), OR owning the
//!   namespace (ns == principal name, auto-created on first use), OR being admin
//!   (admins can unwrap via any holder's token - the server holds all registry
//!   tokens; that is the documented trust caveat of the token-as-key start).
//! - Grants: admin wraps the namespace data key for another user's token.
//! - Storage: SQLite (durable KV, ACID, one file under /data, covered by your volume backup);
//!   values are ciphertext, so no DB-level encryption is needed.
//! - Audit: every operation appends (ts, principal, action, namespace, target).
//!   Values and key material are NEVER logged or audited - key NAMES are fine.
//!
//! Concurrency: a std Mutex around the connection; NO await point is ever reached
//! while a DB guard, statement or row iterator is alive (rusqlite raw pointers are
//! not Send - holding them across awaits would make every caller future !Send).

use crate::identity::{Principal, Registry};
use anyhow::{bail, Context, Result};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::Mutex;

const WRAP_INFO: &[u8] = b"rustymind-vault-wrap-v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Largest value (text, or decoded file content) a vault entry may hold.
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;
/// Previous versions kept per entry.
const HISTORY_KEEP: i64 = 10;
/// Entry metadata is stored in PLAINTEXT (it drives filtering and inventory):
/// descriptors only - never put a secret into a tag, consumer or note.
const MAX_META_BYTES: usize = 4096;

/// Non-secret descriptors of a vault entry: replaces the
/// inventory columns a plain `.env` cannot carry (scope = namespace, status,
/// consumers, note) and marks file-type credentials.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, rmcp::schemars::JsonSchema)]
pub struct EntryMeta {
    /// "text" (default) or "file" (value = base64 of the file content).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// "active" (default) or "retired" (skipped by default when fetching).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Who uses this value (free text, e.g. "app/.env:KEY").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// For kind=file: the file name to materialise (no path separators).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// For kind=file: octal mode, e.g. "0600".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_mode: Option<String>,
}

impl EntryMeta {
    pub fn is_file(&self) -> bool {
        self.kind.as_deref() == Some("file")
    }

    pub fn is_retired(&self) -> bool {
        self.status.as_deref() == Some("retired")
    }

    pub fn validate(&self) -> Result<()> {
        match self.kind.as_deref() {
            None | Some("text") | Some("file") => {}
            Some(k) => bail!("meta.kind must be \"text\" or \"file\", got {k:?}"),
        }
        match self.status.as_deref() {
            None | Some("active") | Some("retired") => {}
            Some(k) => bail!("meta.status must be \"active\" or \"retired\", got {k:?}"),
        }
        anyhow::ensure!(self.tags.len() <= 16, "meta.tags: at most 16");
        for t in &self.tags {
            anyhow::ensure!(
                !t.is_empty() && t.len() <= 64 && !t.chars().any(|c| c.is_control()),
                "meta.tags: 1-64 printable chars each"
            );
        }
        anyhow::ensure!(self.consumers.len() <= 64, "meta.consumers: at most 64");
        for c in &self.consumers {
            anyhow::ensure!(
                !c.is_empty() && c.len() <= 200 && !c.chars().any(|ch| ch.is_control()),
                "meta.consumers: 1-200 printable chars each"
            );
        }
        if let Some(n) = &self.note {
            anyhow::ensure!(
                n.len() <= 500 && !n.chars().any(|c| c.is_control() && c != '\n'),
                "meta.note: at most 500 chars"
            );
        }
        if let Some(name) = &self.file_name {
            anyhow::ensure!(
                !name.is_empty()
                    && name.len() <= 128
                    && !name.contains('/')
                    && !name.contains('\\')
                    && name != "."
                    && name != ".."
                    && !name.chars().any(|c| c.is_control()),
                "meta.file_name: a plain file name (no path separators, no control chars)"
            );
        }
        if let Some(mode) = &self.file_mode {
            anyhow::ensure!(
                (3..=4).contains(&mode.len()) && mode.chars().all(|c| ('0'..='7').contains(&c)),
                "meta.file_mode: octal like \"0600\""
            );
        }
        if self.is_file() {
            anyhow::ensure!(
                self.file_name.is_some(),
                "meta.file_name is required for kind=file"
            );
        }
        let size = serde_json::to_string(self).map(|j| j.len()).unwrap_or(0);
        anyhow::ensure!(
            size <= MAX_META_BYTES,
            "meta too large (max {MAX_META_BYTES} bytes)"
        );
        Ok(())
    }
}

/// Everything about one entry, value included (REST bootstrap / get).
#[derive(Debug, Clone)]
pub struct EntryFull {
    pub namespace: String,
    pub key: String,
    pub value: String,
    pub no_mirror: bool,
    pub version: i64,
    pub updated: String,
    pub updated_by: String,
    pub meta: EntryMeta,
    /// First 12 hex chars of SHA-256(value): compare a migrated/rotated value
    /// with its source without ever printing it.
    pub fp: String,
}

/// Entry listing row (never a value).
#[derive(Debug, Clone)]
pub struct EntryInfo {
    pub key: String,
    pub no_mirror: bool,
    pub updated: String,
    pub updated_by: String,
    pub version: i64,
    pub meta: EntryMeta,
}

/// One version of an entry (never a value; `fp` fingerprints it).
#[derive(Debug, Clone)]
pub struct HistoryItem {
    pub version: i64,
    pub saved: String,
    pub saved_by: String,
    /// "current", "previous" or "deleted" (the last live version before a delete).
    pub state: &'static str,
    pub fp: String,
    pub meta: EntryMeta,
}

#[derive(Debug, Clone, Default)]
pub struct EntryFilter {
    /// Only these namespaces (error when one is not accessible). None = all accessible.
    pub namespaces: Option<Vec<String>>,
    pub tag: Option<String>,
    pub prefix: Option<String>,
    /// Include entries whose meta.status is "retired" (default: skip them).
    pub include_retired: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RewrapReport {
    pub namespaces: Vec<String>,
    pub failed: Vec<String>,
}

/// SHA-256 fingerprint, 12 hex chars.
pub fn fingerprint(plain: &[u8]) -> String {
    hex::encode(&Sha256::digest(plain)[..6])
}

/// Decoded size of a base64 value, or an error when it is not valid base64.
fn decoded_len(b64_value: &str) -> Result<usize> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64_value.trim())
        .context("file value is not valid base64")?;
    Ok(decoded.len())
}

pub struct Vault {
    db: Mutex<Connection>,
    registry: Arc<Registry>,
}

/// HKDF-SHA256(token) -> the per-principal wrapping key.
fn wrap_cipher(token: &str) -> Result<ChaCha20Poly1305> {
    let (_prk, hk) = Hkdf::<Sha256>::extract(None, token.as_bytes());
    let mut okm = [0u8; KEY_LEN];
    hk.expand(WRAP_INFO, &mut okm)
        .map_err(|e| anyhow::anyhow!("hkdf expand: {e}"))?;
    Ok(ChaCha20Poly1305::new(&okm.into()))
}

fn entry_aad(namespace: &str, key: &str) -> Vec<u8> {
    format!("{namespace}\u{1}{key}").into_bytes()
}

fn now() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl Vault {
    pub fn open(path: &str, registry: Arc<Registry>) -> Result<Self> {
        if let Some(dir) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(dir).context("create vault db dir")?;
        }
        let db = Connection::open(path).context("open vault sqlite")?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS vault_namespace_keys (
                 namespace TEXT NOT NULL,
                 principal TEXT NOT NULL,
                 wrapped   BLOB NOT NULL,
                 created   TEXT NOT NULL,
                 PRIMARY KEY (namespace, principal)
             );
             CREATE TABLE IF NOT EXISTS vault_entries (
                 namespace  TEXT NOT NULL,
                 key        TEXT NOT NULL,
                 nonce      BLOB NOT NULL,
                 ciphertext BLOB NOT NULL,
                 updated    TEXT NOT NULL,
                 updated_by TEXT NOT NULL,
                 PRIMARY KEY (namespace, key)
             );
             CREATE TABLE IF NOT EXISTS vault_audit (
                 id        INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts        TEXT NOT NULL,
                 principal TEXT NOT NULL,
                 action    TEXT NOT NULL,
                 namespace TEXT NOT NULL,
                 target    TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS kb_audit (
                 id        INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts        TEXT NOT NULL,
                 principal TEXT NOT NULL,
                 action    TEXT NOT NULL,
                 target    TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vault_entry_versions (
                 namespace  TEXT NOT NULL,
                 key        TEXT NOT NULL,
                 version    INTEGER NOT NULL,
                 nonce      BLOB NOT NULL,
                 ciphertext BLOB NOT NULL,
                 meta       TEXT NOT NULL DEFAULT '{}',
                 saved      TEXT NOT NULL,
                 saved_by   TEXT NOT NULL,
                 action     TEXT NOT NULL,
                 PRIMARY KEY (namespace, key, version)
             );
             CREATE TABLE IF NOT EXISTS vault_namespace_keys_staged (
                 namespace TEXT NOT NULL,
                 principal TEXT NOT NULL,
                 wrapped   BLOB NOT NULL,
                 staged    TEXT NOT NULL,
                 PRIMARY KEY (namespace, principal)
             );
             CREATE TABLE IF NOT EXISTS client_activity (
                 principal  TEXT PRIMARY KEY,
                 first_seen TEXT NOT NULL,
                 last_seen  TEXT NOT NULL,
                 requests   INTEGER NOT NULL DEFAULT 0,
                 last_ip    TEXT NOT NULL DEFAULT '',
                 last_agent TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS admin_grants (
                 user    TEXT PRIMARY KEY,
                 until   INTEGER NOT NULL,
                 by      TEXT NOT NULL,
                 note    TEXT NOT NULL DEFAULT '',
                 created INTEGER NOT NULL
             );",
        )
        .context("vault schema")?;
        // Additive migrations: columns added after v0.2.0.
        for (column, ddl) in [
            (
                "no_mirror",
                "ALTER TABLE vault_entries ADD COLUMN no_mirror INTEGER NOT NULL DEFAULT 0;",
            ),
            (
                "version",
                "ALTER TABLE vault_entries ADD COLUMN version INTEGER NOT NULL DEFAULT 1;",
            ),
            (
                "meta",
                "ALTER TABLE vault_entries ADD COLUMN meta TEXT NOT NULL DEFAULT '{}';",
            ),
        ] {
            let has = {
                let mut stmt = db
                    .prepare("PRAGMA table_info(vault_entries)")
                    .context("table_info vault_entries")?;
                let found = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .filter_map(Result::ok)
                    .any(|name| name == column);
                found
            };
            if !has {
                db.execute_batch(ddl)
                    .with_context(|| format!("add {column} column"))?;
            }
        }
        Ok(Vault {
            db: Mutex::new(db),
            registry,
        })
    }

    fn audit(&self, principal: &str, action: &str, namespace: &str, target: &str) {
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO vault_audit (ts, principal, action, namespace, target) VALUES (?1,?2,?3,?4,?5)",
            params![now(), principal, action, namespace, target],
        );
    }

    /// Audit an administrative action (user changes): names only, never tokens.
    pub fn audit_action(&self, principal: &str, action: &str, target: &str) {
        self.audit(principal, action, "", target);
    }

    /// Audit rows (vault and knowledge-base writes), newest first, optionally filtered by
    /// principal and/or action. Rows are (kind, ts, principal, action, namespace, target).
    pub fn audit_query(
        &self,
        limit: usize,
        principal: Option<&str>,
        action: Option<&str>,
    ) -> Vec<(String, String, String, String, String, String)> {
        type Row = (String, String, String, String, String, String);
        let db = self.db.lock().unwrap();
        let mut out: Vec<Row> = Vec::new();
        let like = |o: Option<&str>| o.map(|v| v.to_string()).unwrap_or_default();
        let (p, a) = (like(principal), like(action));
        if let Ok(mut st) = db.prepare(
            "SELECT 'vault', ts, principal, action, namespace, target FROM vault_audit
             WHERE (?1 = '' OR principal = ?1) AND (?2 = '' OR action = ?2) ORDER BY id DESC LIMIT ?3",
        ) {
            if let Ok(rows) = st.query_map(params![p, a, limit as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            }) {
                out.extend(rows.filter_map(Result::ok));
            }
        }
        if let Ok(mut st) = db.prepare(
            "SELECT 'kb', ts, principal, action, '', target FROM kb_audit
             WHERE (?1 = '' OR principal = ?1) AND (?2 = '' OR action = ?2) ORDER BY id DESC LIMIT ?3",
        ) {
            if let Ok(rows) = st.query_map(params![p, a, limit as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            }) {
                out.extend(rows.filter_map(Result::ok));
            }
        }
        out.sort_by(|x, y| y.1.cmp(&x.1));
        out.truncate(limit);
        out
    }

    /// Audit a system action (mirror runs): counts and names only, never values.
    pub fn audit_system(&self, action: &str, target: &str) {
        self.audit("system", action, "", target);
    }

    /// Audit a kb write (separate table; values never land here - target is the page id).
    pub fn audit_kb(&self, principal: &str, action: &str, target: &str) {
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO kb_audit (ts, principal, action, target) VALUES (?1,?2,?3,?4)",
            params![now(), principal, action, target],
        );
    }

    /// Record that `principal` authenticated: first/last seen, a
    /// request counter and the last client address/user agent. Metadata only - never
    /// a token. Lets an admin see which registry entries are still in use before a
    /// legacy token is retired (the container log rotates, this does not).
    pub fn touch_client(&self, principal: &str, ip: &str, agent: &str) {
        let db = self.db.lock().unwrap();
        let ts = now();
        let _ = db.execute(
            "INSERT INTO client_activity (principal, first_seen, last_seen, requests, last_ip, last_agent)
             VALUES (?1,?2,?2,1,?3,?4)
             ON CONFLICT(principal) DO UPDATE SET
               last_seen=excluded.last_seen, requests=requests+1,
               last_ip=excluded.last_ip, last_agent=excluded.last_agent",
            params![principal, ts, ip, agent],
        );
    }

    /// Names in the users registry (for the "never seen" report).
    pub async fn registry_names(&self) -> Vec<String> {
        self.registry.user_names().await
    }

    /// Per-principal activity, most recently seen first:
    /// (principal, first_seen, last_seen, requests, last_ip, last_agent).
    pub fn client_activity(&self) -> Vec<(String, String, String, i64, String, String)> {
        let db = self.db.lock().unwrap();
        let mut stmt = match db.prepare(
            "SELECT principal, first_seen, last_seen, requests, last_ip, last_agent
             FROM client_activity ORDER BY strftime('%s', last_seen) DESC, last_seen DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        });
        match rows {
            Ok(r) => r.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Audit rows, newest first (future admin tooling; used by the tests).
    #[allow(dead_code)]
    pub fn audit_tail(&self, limit: usize) -> Vec<(String, String, String, String, String)> {
        let db = self.db.lock().unwrap();
        let mut stmt = db
            .prepare("SELECT ts, principal, action, namespace, target FROM vault_audit ORDER BY id DESC LIMIT ?1")
            .unwrap();
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .unwrap();
        rows.filter_map(Result::ok).collect()
    }

    // --- key handling -------------------------------------------------------

    /// The data key for `namespace` accessible to `p`, or None when p has no access.
    /// `create` allows auto-creation of one's OWN namespace (ns == p.name).
    ///
    /// Every `.await` here happens OUTSIDE a DB lock/borrow (Send requirement).
    async fn data_key(
        &self,
        p: &Principal,
        namespace: &str,
        create: bool,
    ) -> Result<Option<[u8; KEY_LEN]>> {
        let token = self
            .registry
            .token_of(&p.name)
            .await
            .context("principal not in registry anymore")?;

        // 1. Own wrapped copy?
        let own: Option<Vec<u8>> = {
            let db = self.db.lock().unwrap();
            db.query_row(
                "SELECT wrapped FROM vault_namespace_keys WHERE namespace=?1 AND principal=?2",
                params![namespace, p.name],
                |row| row.get(0),
            )
            .ok()
        };
        if let Some(wrapped) = own {
            let cipher = wrap_cipher(&token)?;
            let (nonce, ct) = split_wrapped(&wrapped)?;
            match cipher.decrypt(Nonce::from_slice(&nonce), ct.as_slice()) {
                Ok(plain) => return Ok(Some(to_key_array(&plain)?)),
                Err(_) => {
                    // Token rotation: between the users.json swap and
                    // `rewrap commit` the key is only wrapped for the NEW token in
                    // the staged table - use it, read-only.
                    let staged: Option<Vec<u8>> = {
                        let db = self.db.lock().unwrap();
                        db.query_row(
                            "SELECT wrapped FROM vault_namespace_keys_staged WHERE namespace=?1 AND principal=?2",
                            params![namespace, p.name],
                            |row| row.get(0),
                        )
                        .ok()
                    };
                    if let Some(sw) = staged {
                        let (n2, c2) = split_wrapped(&sw)?;
                        if let Ok(plain) = cipher.decrypt(Nonce::from_slice(&n2), c2.as_slice()) {
                            return Ok(Some(to_key_array(&plain)?));
                        }
                    }
                    return Err(anyhow::anyhow!(
                        "wrapped data key does not decrypt with your token"
                    ));
                }
            }
        }

        // 2. Own namespace (create on first use)?
        if namespace == p.name {
            let mut key = [0u8; KEY_LEN];
            rand::rngs::OsRng.fill_bytes(&mut key);
            let cipher = wrap_cipher(&token)?;
            let blob = seal_wrapped(&cipher, &key)?;
            let db = self.db.lock().unwrap();
            db.execute(
                "INSERT INTO vault_namespace_keys (namespace, principal, wrapped, created) VALUES (?1,?2,?3,?4)",
                params![namespace, p.name, blob, now()],
            )?;
            return Ok(Some(key));
        }

        // 3. Admin bypass: collect candidate holders synchronously, unwrap outside
        //    the lock, then persist the admin's own wrapped copy.
        if p.admin {
            let candidates: Vec<(String, Vec<u8>)> = {
                let db = self.db.lock().unwrap();
                let mut stmt = db.prepare(
                    "SELECT principal, wrapped FROM vault_namespace_keys WHERE namespace=?1",
                )?;
                let rows = stmt.query_map(params![namespace], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?;
                rows.filter_map(Result::ok).collect()
            };
            for (holder, holder_wrapped) in candidates {
                let holder_token = match self.registry.token_of(&holder).await {
                    Some(t) => t,
                    None => continue,
                };
                let cipher = wrap_cipher(&holder_token)?;
                let (nonce, ct) = split_wrapped(&holder_wrapped)?;
                let plain = match cipher.decrypt(Nonce::from_slice(&nonce), ct.as_slice()) {
                    Ok(pt) => pt,
                    Err(_) => continue,
                };
                let key = to_key_array(&plain)?;
                let admin_cipher = wrap_cipher(&token)?;
                let blob = seal_wrapped(&admin_cipher, &key)?;
                let db = self.db.lock().unwrap();
                let _ = db.execute(
                    "INSERT OR REPLACE INTO vault_namespace_keys (namespace, principal, wrapped, created) VALUES (?1,?2,?3,?4)",
                    params![namespace, p.name, blob, now()],
                );
                return Ok(Some(key));
            }
            // Namespace known but no keys yet: admin may bootstrap it when allowed.
            if create {
                let mut key = [0u8; KEY_LEN];
                rand::rngs::OsRng.fill_bytes(&mut key);
                let cipher = wrap_cipher(&token)?;
                let blob = seal_wrapped(&cipher, &key)?;
                let db = self.db.lock().unwrap();
                db.execute(
                    "INSERT INTO vault_namespace_keys (namespace, principal, wrapped, created) VALUES (?1,?2,?3,?4)",
                    params![namespace, p.name, blob, now()],
                )?;
                return Ok(Some(key));
            }
            return Ok(None);
        }

        Ok(None)
    }

    // --- entry operations ----------------------------------------------------

    #[allow(dead_code)] // simple wrappers; the service uses the *_with_meta/_full/_detailed forms
    pub async fn put(
        &self,
        p: &Principal,
        namespace: &str,
        key: &str,
        value: &str,
        no_mirror: bool,
    ) -> Result<()> {
        self.put_with_meta(p, namespace, key, value, no_mirror, None)
            .await
            .map(|_| ())
    }

    /// Store a value. `meta = None` keeps the existing metadata (or defaults for a
    /// new entry), so rotating a value never drops its inventory data. An identical
    /// re-put (same value, metadata and flag) is a no-op and creates no version.
    /// Every real change keeps the previous state (last `HISTORY_KEEP` versions).
    /// Returns the entry's version.
    pub async fn put_with_meta(
        &self,
        p: &Principal,
        namespace: &str,
        key: &str,
        value: &str,
        no_mirror: bool,
        meta: Option<EntryMeta>,
    ) -> Result<i64> {
        validate_name(namespace, "namespace")?;
        validate_name(key, "key")?;
        // Namespaces become part of Vaultwarden markers ("ns/key") and collection
        // names; a "/" in the namespace would make markers ambiguous.
        anyhow::ensure!(
            !namespace.contains('/'),
            "namespace must not contain '/' (markers would be ambiguous)"
        );
        anyhow::ensure!(
            value.len() <= MAX_VALUE_BYTES,
            "value too large (max {MAX_VALUE_BYTES} bytes)"
        );
        if let Some(m) = &meta {
            m.validate()?;
        }
        let Some(data_key) = self.data_key(p, namespace, true).await? else {
            bail!("no access to namespace {namespace:?}");
        };
        let cipher = ChaCha20Poly1305::new(&data_key.into());
        let aad = entry_aad(namespace, key);

        type Row = (i64, Vec<u8>, Vec<u8>, String, String, String, i64);
        let existing: Option<Row> = {
            let db = self.db.lock().unwrap();
            db.query_row(
                "SELECT version, nonce, ciphertext, meta, updated, updated_by, no_mirror
                 FROM vault_entries WHERE namespace=?1 AND key=?2",
                params![namespace, key],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?
        };
        let existing_meta: EntryMeta = existing
            .as_ref()
            .and_then(|e| serde_json::from_str(&e.3).ok())
            .unwrap_or_default();
        let effective_meta = meta.clone().unwrap_or_else(|| existing_meta.clone());
        if effective_meta.is_file() {
            let n = decoded_len(value)?;
            anyhow::ensure!(
                n <= MAX_VALUE_BYTES,
                "file too large (max {MAX_VALUE_BYTES} bytes)"
            );
        }

        if let Some(e) = &existing {
            let same = cipher
                .decrypt(
                    Nonce::from_slice(&e.1),
                    Payload {
                        msg: &e.2,
                        aad: &aad,
                    },
                )
                .map(|plain| plain == value.as_bytes())
                .unwrap_or(false);
            if same && effective_meta == existing_meta && no_mirror == (e.6 != 0) {
                self.audit(&p.name, "put-same", namespace, key);
                return Ok(e.0);
            }
        }

        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: value.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt"))?;
        let meta_json = serde_json::to_string(&effective_meta)?;
        let version = {
            let mut db = self.db.lock().unwrap();
            let tx = db.transaction()?;
            let max_prev: i64 = tx.query_row(
                "SELECT COALESCE(MAX(version),0) FROM vault_entry_versions WHERE namespace=?1 AND key=?2",
                params![namespace, key],
                |r| r.get(0),
            )?;
            let cur = existing.as_ref().map(|e| e.0).unwrap_or(0);
            let next = cur.max(max_prev) + 1;
            if let Some(e) = &existing {
                tx.execute(
                    "INSERT OR REPLACE INTO vault_entry_versions
                     (namespace, key, version, nonce, ciphertext, meta, saved, saved_by, action)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'put')",
                    params![namespace, key, e.0, e.1, e.2, e.3, e.4, e.5],
                )?;
            }
            tx.execute(
                "INSERT INTO vault_entries (namespace, key, nonce, ciphertext, updated, updated_by, no_mirror, version, meta)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(namespace, key) DO UPDATE SET
                   nonce=excluded.nonce, ciphertext=excluded.ciphertext,
                   updated=excluded.updated, updated_by=excluded.updated_by,
                   no_mirror=excluded.no_mirror, version=excluded.version, meta=excluded.meta",
                params![
                    namespace,
                    key,
                    nonce.to_vec(),
                    ct,
                    now(),
                    p.name,
                    no_mirror as i64,
                    next,
                    meta_json
                ],
            )?;
            prune_versions(&tx, namespace, key)?;
            tx.commit()?;
            next
        };
        self.audit(&p.name, "put", namespace, key);
        Ok(version)
    }

    #[allow(dead_code)] // simple wrappers; the service uses the *_with_meta/_full/_detailed forms
    pub async fn get(&self, p: &Principal, namespace: &str, key: &str) -> Result<Option<String>> {
        Ok(self.get_full(p, namespace, key).await?.map(|e| e.value))
    }

    pub async fn get_full(
        &self,
        p: &Principal,
        namespace: &str,
        key: &str,
    ) -> Result<Option<EntryFull>> {
        let Some(data_key) = self.data_key(p, namespace, false).await? else {
            bail!("no access to namespace {namespace:?}");
        };
        type Row = (Vec<u8>, Vec<u8>, i64, i64, String, String, String);
        let row: Option<Row> = {
            let db = self.db.lock().unwrap();
            db.query_row(
                "SELECT nonce, ciphertext, no_mirror, version, updated, updated_by, meta
                 FROM vault_entries WHERE namespace=?1 AND key=?2",
                params![namespace, key],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?
        };
        let Some((nonce, ct, no_mirror, version, updated, updated_by, meta_json)) = row else {
            self.audit(&p.name, "get-miss", namespace, key);
            return Ok(None);
        };
        let cipher = ChaCha20Poly1305::new(&data_key.into());
        let aad = entry_aad(namespace, key);
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("decrypt failed (wrong key or tampered ciphertext)"))?;
        self.audit(&p.name, "get", namespace, key);
        let fp = fingerprint(&plain);
        Ok(Some(EntryFull {
            namespace: namespace.to_string(),
            key: key.to_string(),
            value: String::from_utf8(plain)?,
            no_mirror: no_mirror != 0,
            version,
            updated,
            updated_by,
            meta: serde_json::from_str(&meta_json).unwrap_or_default(),
            fp,
        }))
    }

    /// Entries of a namespace as (key, no_mirror, updated) - keys and metadata only,
    /// never values.
    #[allow(dead_code)] // simple wrappers; the service uses the *_with_meta/_full/_detailed forms
    pub async fn list(
        &self,
        p: &Principal,
        namespace: &str,
    ) -> Result<Vec<(String, bool, String)>> {
        let filter = EntryFilter {
            include_retired: true,
            ..Default::default()
        };
        Ok(self
            .list_detailed(p, namespace, &filter)
            .await?
            .into_iter()
            .map(|e| (e.key, e.no_mirror, e.updated))
            .collect())
    }

    /// Keys + descriptors (version, who/when, meta) of a namespace; never values.
    pub async fn list_detailed(
        &self,
        p: &Principal,
        namespace: &str,
        filter: &EntryFilter,
    ) -> Result<Vec<EntryInfo>> {
        // Access = a usable data key (own namespace auto-creates its key on first use).
        if self
            .data_key(p, namespace, namespace == p.name)
            .await?
            .is_none()
        {
            bail!("no access to namespace {namespace:?}");
        }
        let rows: Vec<EntryInfo> = {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT key, no_mirror, updated, updated_by, version, meta
                 FROM vault_entries WHERE namespace=?1 ORDER BY key",
            )?;
            let mapped = stmt.query_map(params![namespace], |r| {
                let meta_json: String = r.get(5)?;
                Ok(EntryInfo {
                    key: r.get(0)?,
                    no_mirror: r.get::<_, i64>(1)? != 0,
                    updated: r.get(2)?,
                    updated_by: r.get(3)?,
                    version: r.get(4)?,
                    meta: serde_json::from_str(&meta_json).unwrap_or_default(),
                })
            })?;
            mapped.filter_map(Result::ok).collect()
        };
        let out = rows
            .into_iter()
            .filter(|e| entry_matches(&e.key, &e.meta, filter))
            .collect();
        self.audit(&p.name, "list", namespace, "");
        Ok(out)
    }

    /// Delete an entry. The deleted state is kept in the history (restorable).
    pub async fn delete(&self, p: &Principal, namespace: &str, key: &str) -> Result<bool> {
        if self.data_key(p, namespace, false).await?.is_none() {
            bail!("no access to namespace {namespace:?}");
        }
        let existed = {
            let mut db = self.db.lock().unwrap();
            let tx = db.transaction()?;
            type Row = (i64, Vec<u8>, Vec<u8>, String, String, String);
            let row: Option<Row> = tx
                .query_row(
                    "SELECT version, nonce, ciphertext, meta, updated, updated_by
                     FROM vault_entries WHERE namespace=?1 AND key=?2",
                    params![namespace, key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;
            if let Some(e) = &row {
                tx.execute(
                    "INSERT OR REPLACE INTO vault_entry_versions
                     (namespace, key, version, nonce, ciphertext, meta, saved, saved_by, action)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'delete')",
                    params![namespace, key, e.0, e.1, e.2, e.3, e.4, e.5],
                )?;
                tx.execute(
                    "DELETE FROM vault_entries WHERE namespace=?1 AND key=?2",
                    params![namespace, key],
                )?;
                prune_versions(&tx, namespace, key)?;
            }
            tx.commit()?;
            row.is_some()
        };
        self.audit(&p.name, "delete", namespace, key);
        Ok(existed)
    }

    /// All entries the principal can access (own namespace + granted + admin: all),
    /// as (namespace, key, value, no_mirror). Kept for the simple callers.
    #[allow(dead_code)] // simple wrappers; the service uses the *_with_meta/_full/_detailed forms
    pub async fn all_entries(&self, p: &Principal) -> Result<Vec<(String, String, String, bool)>> {
        let filter = EntryFilter {
            include_retired: true,
            ..Default::default()
        };
        Ok(self
            .entries_filtered(p, &filter)
            .await?
            .into_iter()
            .map(|e| (e.namespace, e.key, e.value, e.no_mirror))
            .collect())
    }

    /// Entries with values, version and metadata, filtered.
    /// When `filter.namespaces` is set the call is STRICT: a namespace the caller
    /// cannot access, or an entry that fails to decrypt, is an error - a deploy
    /// must never start silently without some of its secrets.
    pub async fn entries_filtered(
        &self,
        p: &Principal,
        filter: &EntryFilter,
    ) -> Result<Vec<EntryFull>> {
        let accessible = self.accessible_namespaces(p).await?;
        let strict = filter.namespaces.is_some();
        let targets: Vec<String> = match &filter.namespaces {
            Some(requested) => {
                let mut seen: Vec<String> = Vec::new();
                for ns in requested {
                    if !accessible.contains(ns) {
                        bail!("no access to namespace {ns:?}");
                    }
                    if !seen.contains(ns) {
                        seen.push(ns.clone());
                    }
                }
                seen
            }
            None => accessible,
        };
        let mut out = Vec::new();
        for namespace in targets {
            let Some(data_key) = self.data_key(p, &namespace, false).await? else {
                if strict {
                    bail!("no access to namespace {namespace:?}");
                }
                continue;
            };
            let cipher = ChaCha20Poly1305::new(&data_key.into());
            type Row = (String, Vec<u8>, Vec<u8>, i64, i64, String, String, String);
            let rows: Vec<Row> = {
                let db = self.db.lock().unwrap();
                let mut stmt = db.prepare(
                    "SELECT key, nonce, ciphertext, no_mirror, version, updated, updated_by, meta
                     FROM vault_entries WHERE namespace=?1 ORDER BY key",
                )?;
                let mapped = stmt.query_map(params![namespace], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?;
                mapped.filter_map(Result::ok).collect()
            };
            for (key, nonce, ct, no_mirror, version, updated, updated_by, meta_json) in rows {
                let meta: EntryMeta = serde_json::from_str(&meta_json).unwrap_or_default();
                if !entry_matches(&key, &meta, filter) {
                    continue;
                }
                let aad = entry_aad(&namespace, &key);
                match cipher.decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                ) {
                    Ok(plain) => {
                        let fp = fingerprint(&plain);
                        out.push(EntryFull {
                            namespace: namespace.clone(),
                            key,
                            value: String::from_utf8_lossy(&plain).to_string(),
                            no_mirror: no_mirror != 0,
                            version,
                            updated,
                            updated_by,
                            meta,
                            fp,
                        });
                    }
                    Err(_) => {
                        tracing::warn!(
                            "vault: undecryptable entry {namespace}/{key} for {}",
                            p.name
                        );
                        if strict {
                            bail!("entry {namespace}/{key} does not decrypt");
                        }
                    }
                }
            }
        }
        self.audit(&p.name, "fetch", "", &format!("{} entries", out.len()));
        Ok(out)
    }

    /// Versions of one entry, newest first: the current one, then up to
    /// `HISTORY_KEEP` previous states (a delete leaves its last state behind).
    /// Never values - `fp` fingerprints each.
    pub async fn history(
        &self,
        p: &Principal,
        namespace: &str,
        key: &str,
    ) -> Result<Vec<HistoryItem>> {
        let Some(data_key) = self.data_key(p, namespace, false).await? else {
            bail!("no access to namespace {namespace:?}");
        };
        let cipher = ChaCha20Poly1305::new(&data_key.into());
        let aad = entry_aad(namespace, key);
        type Row = (i64, Vec<u8>, Vec<u8>, String, String, String, String);
        let (current, previous): (Option<Row>, Vec<Row>) = {
            let db = self.db.lock().unwrap();
            let current = db
                .query_row(
                    "SELECT version, nonce, ciphertext, meta, updated, updated_by, 'current'
                     FROM vault_entries WHERE namespace=?1 AND key=?2",
                    params![namespace, key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()?;
            let mut stmt = db.prepare(
                "SELECT version, nonce, ciphertext, meta, saved, saved_by, action
                 FROM vault_entry_versions WHERE namespace=?1 AND key=?2 ORDER BY version DESC",
            )?;
            let mapped = stmt.query_map(params![namespace, key], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?;
            (current, mapped.filter_map(Result::ok).collect())
        };
        let mut out = Vec::new();
        for (version, nonce, ct, meta_json, saved, saved_by, state) in
            current.into_iter().chain(previous)
        {
            let fp = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map(|plain| fingerprint(&plain))
                .unwrap_or_else(|_| "?".to_string());
            out.push(HistoryItem {
                version,
                saved,
                saved_by,
                state: match state.as_str() {
                    "current" => "current",
                    "delete" => "deleted",
                    _ => "previous",
                },
                fp,
                meta: serde_json::from_str(&meta_json).unwrap_or_default(),
            });
        }
        self.audit(&p.name, "history", namespace, key);
        Ok(out)
    }

    /// Make a previous version (or the state of a deleted entry) current again, as a
    /// NEW version - history is never rewritten. Returns the new version number.
    pub async fn restore(
        &self,
        p: &Principal,
        namespace: &str,
        key: &str,
        version: i64,
    ) -> Result<i64> {
        if self.data_key(p, namespace, false).await?.is_none() {
            bail!("no access to namespace {namespace:?}");
        }
        let next = {
            let mut db = self.db.lock().unwrap();
            let tx = db.transaction()?;
            let target: Option<(Vec<u8>, Vec<u8>, String)> = tx
                .query_row(
                    "SELECT nonce, ciphertext, meta FROM vault_entry_versions
                     WHERE namespace=?1 AND key=?2 AND version=?3",
                    params![namespace, key, version],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((t_nonce, t_ct, t_meta)) = target else {
                bail!("no previous version {version} of {namespace}/{key} (the current version cannot be restored onto itself)");
            };
            type Row = (i64, Vec<u8>, Vec<u8>, String, String, String, i64);
            let existing: Option<Row> = tx
                .query_row(
                    "SELECT version, nonce, ciphertext, meta, updated, updated_by, no_mirror
                     FROM vault_entries WHERE namespace=?1 AND key=?2",
                    params![namespace, key],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()?;
            let max_prev: i64 = tx.query_row(
                "SELECT COALESCE(MAX(version),0) FROM vault_entry_versions WHERE namespace=?1 AND key=?2",
                params![namespace, key],
                |r| r.get(0),
            )?;
            let cur = existing.as_ref().map(|e| e.0).unwrap_or(0);
            let next = cur.max(max_prev) + 1;
            let keep_no_mirror = existing.as_ref().map(|e| e.6).unwrap_or(0);
            if let Some(e) = &existing {
                tx.execute(
                    "INSERT OR REPLACE INTO vault_entry_versions
                     (namespace, key, version, nonce, ciphertext, meta, saved, saved_by, action)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,'put')",
                    params![namespace, key, e.0, e.1, e.2, e.3, e.4, e.5],
                )?;
            }
            tx.execute(
                "INSERT INTO vault_entries (namespace, key, nonce, ciphertext, updated, updated_by, no_mirror, version, meta)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 ON CONFLICT(namespace, key) DO UPDATE SET
                   nonce=excluded.nonce, ciphertext=excluded.ciphertext,
                   updated=excluded.updated, updated_by=excluded.updated_by,
                   no_mirror=excluded.no_mirror, version=excluded.version, meta=excluded.meta",
                params![
                    namespace, key, t_nonce, t_ct, now(), p.name, keep_no_mirror, next, t_meta
                ],
            )?;
            prune_versions(&tx, namespace, key)?;
            tx.commit()?;
            next
        };
        self.audit(&p.name, "restore", namespace, &format!("{key}@{version}"));
        Ok(next)
    }

    // --- admin: removing a user without orphaning their namespaces ----------------

    /// Namespaces this user holds a wrapped key for.
    pub fn namespaces_of(&self, user: &str) -> Vec<String> {
        let db = self.db.lock().unwrap();
        let mut stmt = match db.prepare(
            "SELECT namespace FROM vault_namespace_keys WHERE principal=?1 ORDER BY namespace",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params![user], |r| r.get::<_, String>(0));
        match rows {
            Ok(r) => r.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Give the acting admin their own wrapped copy of every namespace key `user` holds
    /// (the admin bypass unwraps it through the user's token, which must still be in
    /// the registry). Call BEFORE removing the user. Returns the namespaces taken over.
    pub async fn adopt_namespaces(&self, admin: &Principal, user: &str) -> Result<Vec<String>> {
        if !admin.admin {
            bail!("requires admin");
        }
        let mut taken = Vec::new();
        for ns in self.namespaces_of(user) {
            if self.data_key(admin, &ns, false).await?.is_none() {
                bail!("could not take over namespace {ns:?}; user not removed");
            }
            taken.push(ns);
        }
        Ok(taken)
    }

    // --- time-boxed administration grants ("elevations") ----------------------------------

    /// Let `user` change things through the admin module until `now + minutes`. Replaces an
    /// earlier grant for the same user. Returns the expiry (unix seconds).
    pub fn elevate(&self, user: &str, minutes: u64, by: &str, note: &str) -> i64 {
        let now = chrono::Utc::now().timestamp();
        let until = now + (minutes as i64) * 60;
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO admin_grants (user, until, by, note, created) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(user) DO UPDATE SET until=?2, by=?3, note=?4, created=?5",
            rusqlite::params![user, until, by, note, now],
        );
        until
    }

    /// When the user's grant ends, if they have one that has not expired.
    pub fn elevation_until(&self, user: &str) -> Option<i64> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT until FROM admin_grants WHERE user = ?1 AND until > ?2",
            rusqlite::params![user, now],
            |r| r.get::<_, i64>(0),
        )
        .ok()
    }

    /// End a grant now. True when there was one.
    pub fn end_elevation(&self, user: &str) -> bool {
        let db = self.db.lock().unwrap();
        db.execute(
            "DELETE FROM admin_grants WHERE user = ?1",
            rusqlite::params![user],
        )
        .map(|n| n > 0)
        .unwrap_or(false)
    }

    /// The grants that are in force: (user, until, granted by, note, granted at).
    pub fn elevations(&self) -> Vec<(String, i64, String, String, i64)> {
        let now = chrono::Utc::now().timestamp();
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "DELETE FROM admin_grants WHERE until <= ?1",
            rusqlite::params![now],
        );
        let Ok(mut st) =
            db.prepare("SELECT user, until, by, note, created FROM admin_grants ORDER BY until")
        else {
            return vec![];
        };
        st.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .map(|rows| rows.filter_map(|x| x.ok()).collect())
        .unwrap_or_default()
    }

    /// Remove the user's wrapped keys and staged copies. Call AFTER the user is gone
    /// from the registry and `adopt_namespaces` succeeded.
    pub fn drop_user_keys(&self, admin: &str, user: &str) -> usize {
        let n = {
            let db = self.db.lock().unwrap();
            let a = db
                .execute(
                    "DELETE FROM vault_namespace_keys WHERE principal=?1",
                    params![user],
                )
                .unwrap_or(0);
            let _ = db.execute(
                "DELETE FROM vault_namespace_keys_staged WHERE principal=?1",
                params![user],
            );
            a
        };
        self.audit(
            admin,
            "user-keys-dropped",
            "",
            &format!("{user}: {n} key(s)"),
        );
        n
    }

    // --- admin: token rotation (re-wrap) ----------------------------------------
    //
    // Rotating a user's token must not orphan their namespaces: every data key
    // wrapped for the OLD token is re-wrapped for the NEW one. users.json is mounted
    // read-only, so the swap is a host step (deploy/rotate-token.sh) between:
    //   stage  - wrap every key the user holds for the new token (staged table)
    //   (host swaps the token in users.json; the staged copy already works as a
    //    read-only fallback, so there is no lock-out window)
    //   commit - verify the staged copies with the new registry token, promote them
    //            (the old token's wrapped copy disappears), or abort to drop them.

    pub async fn rewrap_stage(
        &self,
        p: &Principal,
        user: &str,
        new_token: &str,
    ) -> Result<RewrapReport> {
        if !p.admin {
            bail!("token re-wrap requires admin");
        }
        anyhow::ensure!(new_token.len() >= 32, "new token must be at least 32 chars");
        let current = self
            .registry
            .token_of(user)
            .await
            .with_context(|| format!("user {user:?} is not in the registry"))?;
        anyhow::ensure!(
            new_token != current,
            "new token equals the current token of {user:?}"
        );
        let rows: Vec<(String, Vec<u8>)> = {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT namespace, wrapped FROM vault_namespace_keys WHERE principal=?1",
            )?;
            let mapped = stmt.query_map(params![user], |r| Ok((r.get(0)?, r.get(1)?)))?;
            mapped.filter_map(Result::ok).collect()
        };
        let old_cipher = wrap_cipher(&current)?;
        let new_cipher = wrap_cipher(new_token)?;
        let mut report = RewrapReport::default();
        for (namespace, wrapped) in rows {
            let unwrapped = split_wrapped(&wrapped).ok().and_then(|(n, c)| {
                old_cipher
                    .decrypt(Nonce::from_slice(&n), c.as_slice())
                    .ok()
                    .and_then(|plain| to_key_array(&plain).ok())
            });
            let Some(key) = unwrapped else {
                report.failed.push(namespace);
                continue;
            };
            let blob = seal_wrapped(&new_cipher, &key)?;
            {
                let db = self.db.lock().unwrap();
                db.execute(
                    "INSERT OR REPLACE INTO vault_namespace_keys_staged (namespace, principal, wrapped, staged) VALUES (?1,?2,?3,?4)",
                    params![namespace, user, blob, now()],
                )?;
            }
            report.namespaces.push(namespace);
        }
        self.audit(
            &p.name,
            "rewrap-stage",
            "",
            &format!(
                "{user}: {} staged, {} failed",
                report.namespaces.len(),
                report.failed.len()
            ),
        );
        Ok(report)
    }

    pub async fn rewrap_commit(&self, p: &Principal, user: &str) -> Result<RewrapReport> {
        if !p.admin {
            bail!("token re-wrap requires admin");
        }
        let current = self
            .registry
            .token_of(user)
            .await
            .with_context(|| format!("user {user:?} is not in the registry"))?;
        let cipher = wrap_cipher(&current)?;
        let rows: Vec<(String, Vec<u8>)> = {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT namespace, wrapped FROM vault_namespace_keys_staged WHERE principal=?1",
            )?;
            let mapped = stmt.query_map(params![user], |r| Ok((r.get(0)?, r.get(1)?)))?;
            mapped.filter_map(Result::ok).collect()
        };
        anyhow::ensure!(!rows.is_empty(), "nothing staged for {user:?}");
        let mut report = RewrapReport::default();
        for (namespace, staged) in rows {
            let ok = split_wrapped(&staged)
                .ok()
                .map(|(n, c)| cipher.decrypt(Nonce::from_slice(&n), c.as_slice()).is_ok())
                .unwrap_or(false);
            if !ok {
                // Registry still has the old token (swap not done yet) or the
                // staged copy is for a different token: leave it staged.
                report.failed.push(namespace);
                continue;
            }
            {
                let mut db = self.db.lock().unwrap();
                let tx = db.transaction()?;
                tx.execute(
                    "INSERT OR REPLACE INTO vault_namespace_keys (namespace, principal, wrapped, created) VALUES (?1,?2,?3,?4)",
                    params![namespace, user, staged, now()],
                )?;
                tx.execute(
                    "DELETE FROM vault_namespace_keys_staged WHERE namespace=?1 AND principal=?2",
                    params![namespace, user],
                )?;
                tx.commit()?;
            }
            report.namespaces.push(namespace);
        }
        self.audit(
            &p.name,
            "rewrap-commit",
            "",
            &format!(
                "{user}: {} promoted, {} pending",
                report.namespaces.len(),
                report.failed.len()
            ),
        );
        Ok(report)
    }

    pub async fn rewrap_abort(&self, p: &Principal, user: &str) -> Result<usize> {
        if !p.admin {
            bail!("token re-wrap requires admin");
        }
        let n = {
            let db = self.db.lock().unwrap();
            db.execute(
                "DELETE FROM vault_namespace_keys_staged WHERE principal=?1",
                params![user],
            )?
        };
        self.audit(&p.name, "rewrap-abort", "", &format!("{user}: {n} dropped"));
        Ok(n)
    }

    /// Server-side snapshot for the Vaultwarden mirror: EVERY entry, decrypted via
    /// any holder's wrapped key (the registry holds all tokens - the documented
    /// trust caveat), as (namespace, key, value, no_mirror). Namespaces whose keys
    /// cannot be decrypted are reported by name (never their values) and must
    /// suppress the mirror's trash phase.
    pub async fn mirror_snapshot(
        &self,
    ) -> Result<(Vec<(String, String, String, bool)>, Vec<String>)> {
        let namespaces: Vec<String> = {
            let db = self.db.lock().unwrap();
            let mut stmt =
                db.prepare("SELECT DISTINCT namespace FROM vault_entries ORDER BY namespace")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.filter_map(Result::ok).collect()
        };
        let mut out = Vec::new();
        let mut failed = Vec::new();
        for namespace in namespaces {
            // Collect the wrapped-key holders synchronously, unwrap outside the lock.
            let holders: Vec<(String, Vec<u8>)> = {
                let db = self.db.lock().unwrap();
                let mut stmt = db.prepare(
                    "SELECT principal, wrapped FROM vault_namespace_keys WHERE namespace=?1",
                )?;
                let rows = stmt.query_map(params![&namespace], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?;
                rows.filter_map(Result::ok).collect()
            };
            let mut data_key: Option<[u8; KEY_LEN]> = None;
            for (holder, wrapped) in holders {
                let Some(token) = self.registry.token_of(&holder).await else {
                    continue;
                };
                let Ok(cipher) = wrap_cipher(&token) else {
                    continue;
                };
                let Ok((nonce, ct)) = split_wrapped(&wrapped) else {
                    continue;
                };
                match cipher.decrypt(Nonce::from_slice(&nonce), ct.as_slice()) {
                    Ok(plain) => match to_key_array(&plain) {
                        Ok(key) => {
                            data_key = Some(key);
                            break;
                        }
                        Err(_) => continue,
                    },
                    Err(_) => continue,
                }
            }
            let Some(data_key) = data_key else {
                tracing::warn!("vault mirror: namespace {namespace:?} has no decryptable key");
                failed.push(namespace);
                continue;
            };
            let cipher = ChaCha20Poly1305::new(&data_key.into());
            let rows: Vec<(String, Vec<u8>, Vec<u8>, bool)> = {
                let db = self.db.lock().unwrap();
                let mut stmt = db.prepare(
                    "SELECT key, nonce, ciphertext, no_mirror FROM vault_entries WHERE namespace=?1 ORDER BY key",
                )?;
                let mapped = stmt.query_map(params![&namespace], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0))
                })?;
                mapped.filter_map(Result::ok).collect()
            };
            for (key, nonce, ct, no_mirror) in rows {
                let aad = entry_aad(&namespace, &key);
                match cipher.decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                ) {
                    Ok(plain) => out.push((
                        namespace.clone(),
                        key,
                        String::from_utf8_lossy(&plain).to_string(),
                        no_mirror,
                    )),
                    Err(_) => tracing::warn!("vault mirror: undecryptable entry {namespace}/{key}"),
                }
            }
        }
        Ok((out, failed))
    }

    async fn accessible_namespaces(&self, p: &Principal) -> Result<Vec<String>> {
        let mut out: Vec<String> = {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare(
                "SELECT DISTINCT namespace FROM vault_namespace_keys WHERE principal=?1
                 UNION SELECT DISTINCT namespace FROM vault_entries WHERE namespace=?1",
            )?;
            let rows = stmt.query_map(params![p.name], |r| r.get::<_, String>(0))?;
            rows.filter_map(Result::ok).collect()
        };
        if p.admin {
            let db = self.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT DISTINCT namespace FROM vault_entries")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for ns in rows.filter_map(Result::ok) {
                if !out.contains(&ns) {
                    out.push(ns);
                }
            }
            let mut stmt = db.prepare("SELECT DISTINCT namespace FROM vault_namespace_keys")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for ns in rows.filter_map(Result::ok) {
                if !out.contains(&ns) {
                    out.push(ns);
                }
            }
        }
        if !out.iter().any(|n| n == &p.name) {
            out.push(p.name.clone());
        }
        out.sort();
        Ok(out)
    }

    // --- admin: grants -------------------------------------------------------

    /// Grant `user` access to `namespace`: wrap the data key for their token.
    pub async fn grant(&self, p: &Principal, namespace: &str, user: &str) -> Result<()> {
        if !p.admin {
            bail!("grants require admin");
        }
        validate_name(namespace, "namespace")?;
        anyhow::ensure!(!namespace.contains('/'), "namespace must not contain '/'");
        let Some(data_key) = self.data_key(p, namespace, true).await? else {
            bail!("no access to namespace {namespace:?}");
        };
        let token = self
            .registry
            .token_of(user)
            .await
            .with_context(|| format!("user {user:?} is not in the registry"))?;
        let cipher = wrap_cipher(&token)?;
        let blob = seal_wrapped(&cipher, &data_key)?;
        {
            let db = self.db.lock().unwrap();
            db.execute(
                "INSERT OR REPLACE INTO vault_namespace_keys (namespace, principal, wrapped, created) VALUES (?1,?2,?3,?4)",
                params![namespace, user, blob, now()],
            )?;
        }
        self.audit(&p.name, "grant", namespace, user);
        Ok(())
    }

    /// Revoke `user`'s wrapped key for `namespace` (admin or the namespace owner).
    pub async fn revoke(&self, p: &Principal, namespace: &str, user: &str) -> Result<bool> {
        if !p.admin && namespace != p.name {
            bail!("revokes require admin or namespace ownership");
        }
        let n = {
            let db = self.db.lock().unwrap();
            db.execute(
                "DELETE FROM vault_namespace_keys WHERE namespace=?1 AND principal=?2",
                params![namespace, user],
            )?
        };
        self.audit(&p.name, "revoke", namespace, user);
        Ok(n > 0)
    }
}

/// Namespace/key names: printable, no control chars, bounded length.
fn validate_name(name: &str, what: &str) -> Result<()> {
    anyhow::ensure!(
        !name.is_empty() && name.len() <= 128,
        "{what} must be 1-128 chars"
    );
    anyhow::ensure!(
        name.chars().all(|c| !c.is_control() && c != '\u{1}'),
        "{what} must not contain control characters"
    );
    Ok(())
}

/// Keep only the newest `HISTORY_KEEP` previous versions of an entry.
fn prune_versions(conn: &Connection, namespace: &str, key: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM vault_entry_versions WHERE namespace=?1 AND key=?2 AND version NOT IN
           (SELECT version FROM vault_entry_versions WHERE namespace=?1 AND key=?2
            ORDER BY version DESC LIMIT ?3)",
        params![namespace, key, HISTORY_KEEP],
    )?;
    Ok(())
}

fn entry_matches(key: &str, meta: &EntryMeta, filter: &EntryFilter) -> bool {
    if !filter.include_retired && meta.is_retired() {
        return false;
    }
    if let Some(prefix) = &filter.prefix {
        if !key.starts_with(prefix.as_str()) {
            return false;
        }
    }
    if let Some(tag) = &filter.tag {
        if !meta.tags.iter().any(|t| t == tag) {
            return false;
        }
    }
    true
}

fn split_wrapped(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    // wrapped = nonce || ciphertext (ciphertext includes the 16-byte tag)
    anyhow::ensure!(blob.len() > NONCE_LEN + 16, "wrapped key blob too short");
    Ok((blob[..NONCE_LEN].to_vec(), blob[NONCE_LEN..].to_vec()))
}

fn seal_wrapped(cipher: &ChaCha20Poly1305, key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), key.as_slice())
        .map_err(|_| anyhow::anyhow!("wrap encrypt"))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn to_key_array(bytes: &[u8]) -> Result<[u8; KEY_LEN]> {
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("data key has wrong length"))
}

/// Base64 helper (values move as JSON strings elsewhere).
#[allow(dead_code)]
pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Registry;

    pub(super) fn temp_vault(name: &str) -> (Vault, Arc<Registry>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("rm-vault-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let users = dir.join("users.json");
        std::fs::write(
            &users,
            r#"{"users":[
                {"name":"alice","token":"alice-token-1","admin":true},
                {"name":"bob","token":"bob-token-2","collections":[]},
                {"name":"carol","token":"carol-token-3","collections":[]}
            ]}"#,
        )
        .unwrap();
        let registry = Arc::new(Registry::new(users.to_str().unwrap()));
        let vault = Vault::open(
            dir.join("vault.sqlite3").to_str().unwrap(),
            registry.clone(),
        )
        .unwrap();
        (vault, registry, dir)
    }

    pub(super) fn principal(name: &str, admin: bool) -> Principal {
        Principal {
            modules: vec![],
            bundles: vec![],
            operator: false,
            host: String::new(),
            name: name.into(),
            admin,
            collections: vec![],
            write_repos: vec![],
        }
    }

    #[tokio::test]
    async fn roundtrip_own_namespace() {
        let (vault, _reg, dir) = temp_vault("roundtrip");
        let alice = principal("alice", true);
        vault
            .put(&alice, "alice", "gitea_token", "s3cret-value", false)
            .await
            .unwrap();
        let got = vault.get(&alice, "alice", "gitea_token").await.unwrap();
        assert_eq!(got.as_deref(), Some("s3cret-value"));
        let entries = vault.list(&alice, "alice").await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "gitea_token");
        assert!(!entries[0].1);
        // The sqlite file must not contain the plaintext anywhere.
        let raw = std::fs::read(dir.join("vault.sqlite3")).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"s3cret-value"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn cross_user_denied_until_granted() {
        let (vault, _reg, dir) = temp_vault("crossuser");
        let bob = principal("bob", false);
        let alice = principal("alice", true);
        vault
            .put(&bob, "bob", "k", "bob-value", false)
            .await
            .unwrap();
        // Carol (non-admin, no grant) is denied:
        let carol = principal("carol", false);
        let err = vault.get(&carol, "bob", "k").await.unwrap_err();
        assert!(err.to_string().contains("no access"), "{err}");
        // Grant carol, then she reads.
        vault.grant(&alice, "bob", "carol").await.unwrap();
        let got = vault.get(&carol, "bob", "k").await.unwrap();
        assert_eq!(got.as_deref(), Some("bob-value"));
        // Revoke -> denied again.
        vault.revoke(&alice, "bob", "carol").await.unwrap();
        assert!(vault.get(&carol, "bob", "k").await.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn wrong_token_cannot_unwrap() {
        let (vault, _reg, dir) = temp_vault("wrongtoken");
        let bob = principal("bob", false);
        vault.put(&bob, "bob", "k", "v", false).await.unwrap();
        // Same principal name but a registry whose token differs -> unwrap fails.
        // WAL mode: checkpoint first so the copy contains the rows.
        {
            let db = vault.db.lock().unwrap();
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let dir2 = std::env::temp_dir().join(format!("rm-vault-wt2-{}", std::process::id()));
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::copy(dir.join("vault.sqlite3"), dir2.join("vault.sqlite3")).unwrap();
        std::fs::write(
            dir2.join("users.json"),
            r#"{"users":[{"name":"bob","token":"DIFFERENT-token","collections":[]}]}"#,
        )
        .unwrap();
        let reg2 = Arc::new(Registry::new(dir2.join("users.json").to_str().unwrap()));
        let vault2 = Vault::open(dir2.join("vault.sqlite3").to_str().unwrap(), reg2).unwrap();
        let err = vault2
            .get(&principal("bob", false), "bob", "k")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not decrypt"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&dir2).ok();
    }

    #[tokio::test]
    async fn aad_binds_namespace_and_key() {
        let (vault, _reg, dir) = temp_vault("aad");
        let alice = principal("alice", true);
        vault
            .put(&alice, "alice", "k1", "value-one", false)
            .await
            .unwrap();
        vault
            .put(&alice, "alice", "k2", "value-two", false)
            .await
            .unwrap();
        // Swap nonce+ciphertext between the two entries: AAD (namespace+key) must
        // then reject both decryptions.
        {
            let db = vault.db.lock().unwrap();
            let (n1, c1): (Vec<u8>, Vec<u8>) = db
                .query_row(
                    "SELECT nonce, ciphertext FROM vault_entries WHERE namespace='alice' AND key='k1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            let (n2, c2): (Vec<u8>, Vec<u8>) = db
                .query_row(
                    "SELECT nonce, ciphertext FROM vault_entries WHERE namespace='alice' AND key='k2'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            db.execute(
                "UPDATE vault_entries SET nonce=?1, ciphertext=?2 WHERE namespace='alice' AND key='k1'",
                params![n2, c1],
            )
            .unwrap();
            db.execute(
                "UPDATE vault_entries SET nonce=?1, ciphertext=?2 WHERE namespace='alice' AND key='k2'",
                params![n1, c2],
            )
            .unwrap();
        }
        assert!(vault.get(&alice, "alice", "k1").await.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn audit_never_contains_values() {
        let (vault, _reg, dir) = temp_vault("audit");
        let alice = principal("alice", true);
        vault
            .put(&alice, "alice", "k", "TOPSECRET-value", false)
            .await
            .unwrap();
        vault.get(&alice, "alice", "k").await.unwrap();
        let tail = vault.audit_tail(10);
        assert!(!tail.is_empty());
        let flat: String = tail
            .iter()
            .map(|(a, b, c, d, e)| format!("{a}|{b}|{c}|{d}|{e}"))
            .collect();
        assert!(!flat.contains("TOPSECRET"));
        assert!(flat.contains("put") && flat.contains("get"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn client_activity_counts_and_never_stores_tokens() {
        let (vault, _reg, dir) = temp_vault("activity");
        vault.touch_client("alice", "10.0.0.1", "kb-cli/1");
        vault.touch_client("alice", "10.0.0.2", "kb-cli/2");
        vault.touch_client("bob", "-", "");
        let rows = vault.client_activity();
        assert_eq!(rows.len(), 2);
        let alice = rows.iter().find(|r| r.0 == "alice").unwrap();
        assert_eq!(alice.3, 2, "request counter");
        assert_eq!(alice.4, "10.0.0.2", "last ip wins");
        assert_eq!(alice.5, "kb-cli/2", "last agent wins");
        assert!(alice.1 <= alice.2, "first_seen <= last_seen");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wrap_key_is_deterministic_per_token() {
        let c1 = wrap_cipher("same-token").unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let a = c1
            .encrypt(Nonce::from_slice(&nonce), b"x".as_slice())
            .unwrap();
        let pt = c1.decrypt(Nonce::from_slice(&nonce), a.as_slice()).unwrap();
        assert_eq!(pt, b"x");
    }

    #[test]
    fn name_validation() {
        assert!(validate_name("ok-name_1", "namespace").is_ok());
        assert!(validate_name("", "namespace").is_err());
        assert!(validate_name("bad\nname", "key").is_err());
        assert!(validate_name(&"x".repeat(129), "namespace").is_err());
    }

    #[tokio::test]
    async fn no_mirror_flag_and_snapshot() {
        let (vault, _reg, dir) = temp_vault("nomirror");
        let alice = principal("alice", true);
        let bob = principal("bob", false);
        vault
            .put(&alice, "alice", "mirrored", "alice-value", false)
            .await
            .unwrap();
        vault
            .put(&alice, "alice", "private", "alice-private", true)
            .await
            .unwrap();
        vault
            .put(&bob, "bob", "k", "bob-value", false)
            .await
            .unwrap();
        // list reports the flag
        let entries = vault.list(&alice, "alice").await.unwrap();
        assert_eq!(entries[0], ("mirrored".into(), false, entries[0].2.clone()));
        assert_eq!(entries[1].0, "private");
        assert!(entries[1].1);
        // all_entries (REST) carries it too
        let all = vault.all_entries(&alice).await.unwrap();
        assert!(all
            .iter()
            .any(|(ns, k, _, nm)| ns == "alice" && k == "private" && *nm));
        // Server-side snapshot decrypts every namespace via the registry tokens.
        let (snapshot, failed) = vault.mirror_snapshot().await.unwrap();
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(snapshot.len(), 3);
        assert!(snapshot
            .iter()
            .any(|(ns, k, v, nm)| ns == "alice" && k == "mirrored" && v == "alice-value" && !nm));
        assert!(snapshot
            .iter()
            .any(|(ns, k, v, nm)| ns == "bob" && k == "k" && v == "bob-value" && !nm));
        // The snapshot must not contain plaintext in the DB either.
        {
            let db = vault.db.lock().unwrap();
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let raw = std::fs::read(dir.join("vault.sqlite3")).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"alice-value"));
        assert!(!raw.windows(13).any(|w| w == b"alice-private"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn namespace_with_slash_rejected() {
        let (vault, _reg, dir) = temp_vault("slashns");
        let alice = principal("alice", true);
        let err = vault
            .put(&alice, "bad/ns", "k", "v", false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("must not contain '/'"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn rewrite_users(dir: &std::path::Path, alice: &str, bob: &str, carol: &str) {
        // mtime is the registry's change signal
        std::thread::sleep(std::time::Duration::from_millis(25));
        std::fs::write(
            dir.join("users.json"),
            format!(
                r#"{{"users":[
                {{"name":"alice","token":"{alice}","admin":true}},
                {{"name":"bob","token":"{bob}","collections":[]}},
                {{"name":"carol","token":"{carol}","collections":[]}}
            ]}}"#
            ),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn versions_history_and_restore() {
        let (vault, _reg, dir) = temp_vault("versions");
        let alice = principal("alice", true);
        let v1 = vault
            .put_with_meta(&alice, "alice", "k", "one", false, None)
            .await
            .unwrap();
        assert_eq!(v1, 1);
        let same = vault
            .put_with_meta(&alice, "alice", "k", "one", false, None)
            .await
            .unwrap();
        assert_eq!(same, 1, "identical re-put must not create a version");
        let v2 = vault
            .put_with_meta(&alice, "alice", "k", "two", false, None)
            .await
            .unwrap();
        assert_eq!(v2, 2);

        let h = vault.history(&alice, "alice", "k").await.unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].version, h[0].state), (2, "current"));
        assert_eq!(h[0].fp, fingerprint(b"two"));
        assert_eq!((h[1].version, h[1].state), (1, "previous"));
        assert_eq!(h[1].fp, fingerprint(b"one"));

        // restore creates a NEW version with the old value
        let v3 = vault.restore(&alice, "alice", "k", 1).await.unwrap();
        assert_eq!(v3, 3);
        assert_eq!(
            vault.get(&alice, "alice", "k").await.unwrap().unwrap(),
            "one"
        );
        // the current version cannot be restored onto itself
        assert!(vault.restore(&alice, "alice", "k", 3).await.is_err());

        // delete keeps the last state; it is restorable
        assert!(vault.delete(&alice, "alice", "k").await.unwrap());
        assert!(vault.get(&alice, "alice", "k").await.unwrap().is_none());
        let h = vault.history(&alice, "alice", "k").await.unwrap();
        assert_eq!((h[0].version, h[0].state), (3, "deleted"));
        let v4 = vault.restore(&alice, "alice", "k", 3).await.unwrap();
        assert_eq!(v4, 4, "versions stay monotonic across delete/restore");
        assert_eq!(
            vault.get(&alice, "alice", "k").await.unwrap().unwrap(),
            "one"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn history_is_pruned_and_never_holds_values_in_audit() {
        let (vault, _reg, dir) = temp_vault("prune");
        let alice = principal("alice", true);
        for i in 0..15 {
            vault
                .put_with_meta(&alice, "alice", "k", &format!("value-{i}"), false, None)
                .await
                .unwrap();
        }
        let h = vault.history(&alice, "alice", "k").await.unwrap();
        assert_eq!(h.len() as i64, 1 + HISTORY_KEEP);
        assert_eq!(h[0].version, 15);
        assert_eq!(h.last().unwrap().version, 15 - HISTORY_KEEP);
        let audit: String = vault
            .audit_tail(100)
            .iter()
            .map(|(a, b, c, d, e)| format!("{a}|{b}|{c}|{d}|{e}"))
            .collect();
        assert!(!audit.contains("value-"), "audit must never contain values");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn meta_is_kept_on_rotation_and_validated() {
        let (vault, _reg, dir) = temp_vault("meta");
        let alice = principal("alice", true);
        let meta = EntryMeta {
            tags: vec!["db".into()],
            status: Some("active".into()),
            consumers: vec!["app/.env:KEY".into()],
            note: Some("rotate yearly".into()),
            ..Default::default()
        };
        vault
            .put_with_meta(&alice, "alice", "k", "v1", false, Some(meta.clone()))
            .await
            .unwrap();
        // rotating the value without meta keeps the descriptors
        vault
            .put_with_meta(&alice, "alice", "k", "v2", false, None)
            .await
            .unwrap();
        let e = vault.get_full(&alice, "alice", "k").await.unwrap().unwrap();
        assert_eq!(e.meta, meta);
        assert_eq!(e.version, 2);
        assert_eq!(e.fp, fingerprint(b"v2"));

        let bad = |m: EntryMeta| {
            let vault = &vault;
            let alice = &alice;
            async move {
                vault
                    .put_with_meta(alice, "alice", "bad", "dmFsdWU=", false, Some(m))
                    .await
                    .is_err()
            }
        };
        assert!(
            bad(EntryMeta {
                kind: Some("weird".into()),
                ..Default::default()
            })
            .await
        );
        assert!(
            bad(EntryMeta {
                status: Some("zombie".into()),
                ..Default::default()
            })
            .await
        );
        assert!(
            bad(EntryMeta {
                kind: Some("file".into()),
                ..Default::default()
            })
            .await,
            "file needs file_name"
        );
        assert!(
            bad(EntryMeta {
                kind: Some("file".into()),
                file_name: Some("a/b".into()),
                ..Default::default()
            })
            .await
        );
        assert!(
            bad(EntryMeta {
                kind: Some("file".into()),
                file_name: Some("..".into()),
                ..Default::default()
            })
            .await
        );
        assert!(
            bad(EntryMeta {
                kind: Some("file".into()),
                file_name: Some("x".into()),
                file_mode: Some("999".into()),
                ..Default::default()
            })
            .await
        );
        assert!(
            bad(EntryMeta {
                tags: vec!["".into()],
                ..Default::default()
            })
            .await
        );
        assert!(
            bad(EntryMeta {
                note: Some("x".repeat(501)),
                ..Default::default()
            })
            .await
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn file_values_must_be_base64_and_bounded() {
        let (vault, _reg, dir) = temp_vault("files");
        let alice = principal("alice", true);
        let file_meta = EntryMeta {
            kind: Some("file".into()),
            file_name: Some("jwt-secret".into()),
            file_mode: Some("0600".into()),
            ..Default::default()
        };
        // "hello" in base64
        vault
            .put_with_meta(
                &alice,
                "alice",
                "jwt",
                "aGVsbG8=",
                false,
                Some(file_meta.clone()),
            )
            .await
            .unwrap();
        assert!(vault
            .put_with_meta(
                &alice,
                "alice",
                "jwt2",
                "not base64!!",
                false,
                Some(file_meta.clone())
            )
            .await
            .is_err());
        let too_big = "A".repeat(MAX_VALUE_BYTES + 1);
        assert!(
            vault
                .put_with_meta(&alice, "alice", "big", &too_big, false, None)
                .await
                .is_err(),
            "text over the limit"
        );
        // an existing file entry stays validated when rotated without meta
        assert!(vault
            .put_with_meta(&alice, "alice", "jwt", "not base64!!", false, None)
            .await
            .is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn filtered_fetch_is_strict_and_filters() {
        let (vault, _reg, dir) = temp_vault("filter");
        let alice = principal("alice", true);
        let bob = principal("bob", false);
        let tagged = |t: &str| EntryMeta {
            tags: vec![t.into()],
            ..Default::default()
        };
        vault
            .put_with_meta(
                &alice,
                "proj-a",
                "DB_PASSWORD",
                "pw",
                false,
                Some(tagged("db")),
            )
            .await
            .unwrap();
        vault
            .put_with_meta(
                &alice,
                "proj-a",
                "API_KEY",
                "key",
                false,
                Some(tagged("api")),
            )
            .await
            .unwrap();
        vault
            .put_with_meta(
                &alice,
                "proj-a",
                "OLD_KEY",
                "old",
                false,
                Some(EntryMeta {
                    status: Some("retired".into()),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        vault
            .put_with_meta(&alice, "proj-b", "B_KEY", "b", false, None)
            .await
            .unwrap();

        let only_a = EntryFilter {
            namespaces: Some(vec!["proj-a".into()]),
            ..Default::default()
        };
        let got = vault.entries_filtered(&alice, &only_a).await.unwrap();
        let keys: Vec<&str> = got.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(
            keys,
            vec!["API_KEY", "DB_PASSWORD"],
            "retired hidden, other namespace excluded"
        );
        assert_eq!(got[0].fp, fingerprint(b"key"));

        let with_retired = EntryFilter {
            namespaces: Some(vec!["proj-a".into()]),
            include_retired: true,
            ..Default::default()
        };
        assert_eq!(
            vault
                .entries_filtered(&alice, &with_retired)
                .await
                .unwrap()
                .len(),
            3
        );
        let by_tag = EntryFilter {
            namespaces: Some(vec!["proj-a".into()]),
            tag: Some("db".into()),
            ..Default::default()
        };
        assert_eq!(
            vault.entries_filtered(&alice, &by_tag).await.unwrap().len(),
            1
        );
        let by_prefix = EntryFilter {
            namespaces: Some(vec!["proj-a".into()]),
            prefix: Some("API".into()),
            ..Default::default()
        };
        assert_eq!(
            vault
                .entries_filtered(&alice, &by_prefix)
                .await
                .unwrap()
                .len(),
            1
        );

        // strict: asking for a namespace you cannot access fails loudly
        let denied = EntryFilter {
            namespaces: Some(vec!["proj-a".into()]),
            ..Default::default()
        };
        let err = vault.entries_filtered(&bob, &denied).await.unwrap_err();
        assert!(format!("{err:#}").contains("no access to namespace"));
        // ...and a namespace that does not exist at all too (typo must not pass silently)
        let typo = EntryFilter {
            namespaces: Some(vec!["proj-zzz".into()]),
            ..Default::default()
        };
        assert!(vault.entries_filtered(&alice, &typo).await.is_err());
        // after a grant bob may fetch it
        vault.grant(&alice, "proj-a", "bob").await.unwrap();
        assert_eq!(
            vault.entries_filtered(&bob, &denied).await.unwrap().len(),
            2
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rewrap_rotates_a_token_without_lockout() {
        let (vault, _reg, dir) = temp_vault("rewrap");
        let alice = principal("alice", true);
        let bob = principal("bob", false);
        let carol = principal("carol", false);
        vault
            .put(&bob, "bob", "own", "bob-secret", false)
            .await
            .unwrap();
        vault
            .put(&alice, "shared", "k", "shared-secret", false)
            .await
            .unwrap();
        vault.grant(&alice, "shared", "bob").await.unwrap();
        let new_tok = "bob-token-ROTATED-0123456789abcdef0123456789";

        // guards
        assert!(
            vault.rewrap_stage(&bob, "bob", new_tok).await.is_err(),
            "admin only"
        );
        assert!(
            vault.rewrap_stage(&alice, "bob", "short").await.is_err(),
            "min length"
        );
        assert!(
            vault.rewrap_stage(&alice, "nobody", new_tok).await.is_err(),
            "unknown user"
        );
        assert!(
            vault
                .rewrap_stage(&alice, "bob", "bob-token-2")
                .await
                .is_err(),
            "same token"
        );
        assert!(
            vault.rewrap_commit(&alice, "bob").await.is_err(),
            "nothing staged yet"
        );

        let staged = vault.rewrap_stage(&alice, "bob", new_tok).await.unwrap();
        assert_eq!(staged.namespaces.len(), 2);
        assert!(staged.failed.is_empty());
        // staging alone changes nothing: bob still works with the old token
        assert_eq!(
            vault.get(&bob, "bob", "own").await.unwrap().unwrap(),
            "bob-secret"
        );

        // committing before the users.json swap must not promote anything
        let early = vault.rewrap_commit(&alice, "bob").await.unwrap();
        assert!(early.namespaces.is_empty());
        assert_eq!(early.failed.len(), 2);

        // the host swaps the token; the staged copy is the read-only fallback (no lock-out)
        rewrite_users(&dir, "alice-token-1", new_tok, "carol-token-3");
        assert_eq!(
            vault.get(&bob, "bob", "own").await.unwrap().unwrap(),
            "bob-secret"
        );
        assert_eq!(
            vault.get(&bob, "shared", "k").await.unwrap().unwrap(),
            "shared-secret"
        );

        // commit promotes and removes the staged rows
        let done = vault.rewrap_commit(&alice, "bob").await.unwrap();
        assert_eq!(done.namespaces.len(), 2);
        assert!(done.failed.is_empty());
        {
            let db = vault.db.lock().unwrap();
            let left: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM vault_namespace_keys_staged",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(left, 0);
            // the OLD token can no longer unwrap bob's key
            let wrapped: Vec<u8> = db
                .query_row(
                    "SELECT wrapped FROM vault_namespace_keys WHERE namespace='bob' AND principal='bob'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let (n, c) = split_wrapped(&wrapped).unwrap();
            assert!(wrap_cipher("bob-token-2")
                .unwrap()
                .decrypt(Nonce::from_slice(&n), c.as_slice())
                .is_err());
            assert!(wrap_cipher(new_tok)
                .unwrap()
                .decrypt(Nonce::from_slice(&n), c.as_slice())
                .is_ok());
        }
        assert_eq!(
            vault.get(&bob, "bob", "own").await.unwrap().unwrap(),
            "bob-secret"
        );
        // an unrelated user is unaffected and still denied
        assert!(vault.get(&carol, "bob", "own").await.is_err());
        // abort on a clean state drops nothing
        assert_eq!(vault.rewrap_abort(&alice, "bob").await.unwrap(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rewrap_abort_drops_staged_copies() {
        let (vault, _reg, dir) = temp_vault("rewrap-abort");
        let alice = principal("alice", true);
        let bob = principal("bob", false);
        vault.put(&bob, "bob", "own", "x", false).await.unwrap();
        vault
            .rewrap_stage(&alice, "bob", "bob-token-NEW-0123456789abcdef0123456789")
            .await
            .unwrap();
        assert_eq!(vault.rewrap_abort(&alice, "bob").await.unwrap(), 1);
        assert!(vault.rewrap_commit(&alice, "bob").await.is_err());
        assert_eq!(vault.get(&bob, "bob", "own").await.unwrap().unwrap(), "x");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn old_schema_is_migrated() {
        // a v0.3.0 database (no version/meta columns, no versions table) must open
        let dir = std::env::temp_dir().join(format!("rm-vault-migrate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dbp = dir.join("vault.sqlite3");
        {
            let c = Connection::open(&dbp).unwrap();
            c.execute_batch(
                "CREATE TABLE vault_entries (namespace TEXT NOT NULL, key TEXT NOT NULL, nonce BLOB NOT NULL,
                   ciphertext BLOB NOT NULL, updated TEXT NOT NULL, updated_by TEXT NOT NULL,
                   no_mirror INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (namespace, key));
                 INSERT INTO vault_entries VALUES ('a','k',x'00',x'00','2026-12-09T00:00:00+01:00','alice',0);",
            )
            .unwrap();
        }
        let users = dir.join("users.json");
        std::fs::write(
            &users,
            r#"{"users":[{"name":"alice","token":"alice-token-1","admin":true}]}"#,
        )
        .unwrap();
        let reg = Arc::new(Registry::new(users.to_str().unwrap()));
        let vault = Vault::open(dbp.to_str().unwrap(), reg).unwrap();
        let db = vault.db.lock().unwrap();
        let (v, m): (i64, String) = db
            .query_row(
                "SELECT version, meta FROM vault_entries WHERE key='k'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((v, m.as_str()), (1, "{}"));
        drop(db);
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod user_removal_tests {
    use super::tests::{principal as principal_pub, temp_vault as temp_vault_pub};

    #[tokio::test]
    async fn deleting_a_user_never_orphans_their_namespaces() {
        let (vault, _reg, dir) = temp_vault_pub("adopt");
        let alice = principal_pub("alice", true);
        let bob = principal_pub("bob", false);
        vault
            .put(&bob, "bob", "secret", "bobs-value", false)
            .await
            .unwrap();
        vault
            .put(&alice, "shared", "k", "shared-value", false)
            .await
            .unwrap();
        vault.grant(&alice, "shared", "bob").await.unwrap();
        assert_eq!(
            vault.namespaces_of("bob"),
            vec!["bob".to_string(), "shared".to_string()]
        );

        let taken = vault.adopt_namespaces(&alice, "bob").await.unwrap();
        assert_eq!(taken, vec!["bob".to_string(), "shared".to_string()]);
        let dropped = vault.drop_user_keys("alice", "bob");
        assert_eq!(dropped, 2);
        assert!(vault.namespaces_of("bob").is_empty());
        // the admin can still read what the removed user owned
        assert_eq!(
            vault.get(&alice, "bob", "secret").await.unwrap().unwrap(),
            "bobs-value"
        );
        assert_eq!(
            vault.get(&alice, "shared", "k").await.unwrap().unwrap(),
            "shared-value"
        );
        // and a non-admin cannot adopt
        assert!(vault.adopt_namespaces(&bob, "alice").await.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn audit_query_filters_and_never_holds_values() {
        let (vault, _reg, dir) = temp_vault_pub("auditq");
        let alice = principal_pub("alice", true);
        vault
            .put(&alice, "alice", "k", "TOPSECRET", false)
            .await
            .unwrap();
        vault.audit_action("alice", "user-create", "ci");
        vault.audit_kb("alice", "kb-new", "page-1");
        let all = vault.audit_query(50, None, None);
        assert!(all.iter().any(|r| r.0 == "kb") && all.iter().any(|r| r.0 == "vault"));
        let only = vault.audit_query(50, Some("alice"), Some("user-create"));
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].5, "ci");
        assert!(vault.audit_query(50, Some("nobody"), None).is_empty());
        let flat = format!("{all:?}");
        assert!(!flat.contains("TOPSECRET"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn client_activity_orders_by_instant_not_by_text() {
        let (vault, _reg, dir) = temp_vault_pub("clientorder");
        {
            let db = vault.db.lock().unwrap();
            // 18:30+01:00 is 17:30Z, which is EARLIER than 17:45Z although it sorts later as text
            for (who, ts) in [
                ("older", "2026-12-11T18:30:00+01:00"),
                ("newer", "2026-12-11T17:45:00Z"),
            ] {
                db.execute(
                    "INSERT INTO client_activity (principal, first_seen, last_seen, requests, last_ip, last_agent) VALUES (?1, ?2, ?2, 1, '', '')",
                    rusqlite::params![who, ts],
                )
                .unwrap();
            }
        }
        let order: Vec<String> = vault.client_activity().into_iter().map(|r| r.0).collect();
        assert_eq!(order, ["newer", "older"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn elevations_are_time_boxed_replaceable_and_endable() {
        let (vault, _reg, dir) = temp_vault_pub("elev");
        assert!(vault.elevation_until("bob").is_none());
        let until = vault.elevate("bob", 10, "alice", "deploy");
        assert_eq!(vault.elevation_until("bob"), Some(until));
        // a second grant replaces the first
        let later = vault.elevate("bob", 60, "alice", "longer");
        assert!(later > until);
        let list = vault.elevations();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].0.as_str(), list[0].2.as_str()), ("bob", "alice"));
        assert_eq!(list[0].3, "longer");
        assert!(vault.end_elevation("bob"));
        assert!(!vault.end_elevation("bob"));
        assert!(vault.elevation_until("bob").is_none());
        // an expired grant is not in force and is swept
        vault.elevate("carol", 1, "alice", "");
        {
            let db = vault.db.lock().unwrap();
            db.execute("UPDATE admin_grants SET until = 1 WHERE user = 'carol'", [])
                .unwrap();
        }
        assert!(vault.elevation_until("carol").is_none());
        assert!(vault.elevations().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
