//! Audit history, client activity and time-boxed administration grants.
//!
//! This module deliberately shares the existing SQLite file with older rustyMind
//! installations. The table names are retained for audit-history compatibility; no
//! vault entry, key, version or staged-key table is created or read here.

use crate::identity::Registry;
use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use std::sync::{Arc, Mutex};

pub struct Audit {
    db: Mutex<Connection>,
    registry: Arc<Registry>,
}

fn now() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl Audit {
    pub fn open(path: &str, registry: Arc<Registry>) -> Result<Self> {
        if let Some(dir) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(dir).context("create audit db dir")?;
        }
        let db = Connection::open(path).context("open audit sqlite")?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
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
        .context("audit schema")?;
        Ok(Audit {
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

    /// Audit rows (administrative and knowledge-base writes), newest first, optionally
    /// filtered by principal and/or action. Rows are (kind, ts, principal, action, namespace, target).
    /// The `vault` kind is the historical name of the administrative audit table.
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

    /// Audit a kb write (separate table; values never land here - target is the page id).
    pub fn audit_kb(&self, principal: &str, action: &str, target: &str) {
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO kb_audit (ts, principal, action, target) VALUES (?1,?2,?3,?4)",
            params![now(), principal, action, target],
        );
    }

    /// Record that `principal` authenticated: first/last seen, a request counter and the
    /// last client address/user agent. Metadata only - never a token.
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

    /// Audit rows, newest first (used by tests and future admin tooling).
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_audit(name: &str) -> (Audit, Arc<Registry>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rm-audit-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let users = dir.join("users.json");
        std::fs::write(
            &users,
            r#"{"users":[{"name":"alice","token":"test-token","admin":true}]}"#,
        )
        .unwrap();
        let registry = Arc::new(Registry::new(users.to_str().unwrap()));
        let audit = Audit::open(
            dir.join("audit.sqlite3").to_str().unwrap(),
            registry.clone(),
        )
        .unwrap();
        (audit, registry, dir)
    }

    #[test]
    fn fresh_db_has_no_vault_entry_tables() {
        let (audit, _registry, dir) = temp_audit("schema");
        let db = audit.db.lock().unwrap();
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('vault_entries','vault_namespace_keys','vault_entry_versions')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        drop(db);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn audit_and_kb_writes_are_queryable() {
        let (audit, _registry, dir) = temp_audit("query");
        audit.audit_action("alice", "user-create", "ci");
        audit.audit_kb("alice", "kb-new", "page-1");
        let all = audit.audit_query(50, None, None);
        assert!(all.iter().any(|r| r.0 == "kb") && all.iter().any(|r| r.0 == "vault"));
        let only = audit.audit_query(50, Some("alice"), Some("user-create"));
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].5, "ci");
        assert!(audit.audit_query(50, Some("nobody"), None).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn client_activity_counts_without_tokens() {
        let (audit, _registry, dir) = temp_audit("activity");
        audit.touch_client("alice", "10.0.0.1", "kb-cli/1");
        audit.touch_client("alice", "10.0.0.2", "kb-cli/2");
        audit.touch_client("bob", "-", "");
        let rows = audit.client_activity();
        assert_eq!(rows.len(), 2);
        let alice = rows.iter().find(|r| r.0 == "alice").unwrap();
        assert_eq!(alice.3, 2);
        assert_eq!(alice.4, "10.0.0.2");
        assert_eq!(alice.5, "kb-cli/2");
        assert!(alice.1 <= alice.2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn elevations_are_time_boxed_replaceable_and_endable() {
        let (audit, _registry, dir) = temp_audit("elev");
        assert!(audit.elevation_until("bob").is_none());
        let until = audit.elevate("bob", 10, "alice", "deploy");
        assert_eq!(audit.elevation_until("bob"), Some(until));
        let later = audit.elevate("bob", 60, "alice", "longer");
        assert!(later > until);
        let list = audit.elevations();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].0.as_str(), list[0].2.as_str()), ("bob", "alice"));
        assert_eq!(list[0].3, "longer");
        assert!(audit.end_elevation("bob"));
        assert!(!audit.end_elevation("bob"));
        assert!(audit.elevation_until("bob").is_none());
        audit.elevate("carol", 1, "alice", "");
        {
            let db = audit.db.lock().unwrap();
            db.execute("UPDATE admin_grants SET until = 1 WHERE user = 'carol'", [])
                .unwrap();
        }
        assert!(audit.elevation_until("carol").is_none());
        assert!(audit.elevations().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
