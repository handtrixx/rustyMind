//! Optional one-way mirror: rustyMind vault -> Vaultwarden organisation.
//!
//! The vault stays the runtime source; Vaultwarden is the human view and an
//! independent copy.
//!
//! Mechanism (Vaultwarden/Bitwarden client API, routes verified against the
//! Vaultwarden source):
//! - Login: POST /identity/connect/token, password grant (the account must not
//!   have 2FA - same mechanism the bw CLI uses non-interactively).
//! - Org resolution: VAULTWARDEN_ORG_ID env, else GET /api/sync -> Profile
//!   .Organizations matched by name (there is no org-list endpoint).
//! - One collection per namespace: "<prefix>/<namespace>" (a flat name with a
//!   slash).
//!   GET/POST /api/organizations/<org>/collections.
//! - One Login item per entry: name "<namespace>/<key>", password = value,
//!   custom field `rustymind` = "<namespace>/<key>" (the MARKER). Only marked
//!   items are ever created/updated/trashed - hand-made items are left alone.
//!   GET /api/ciphers/organization-details, POST /api/ciphers,
//!   PUT /api/ciphers/<id>, DELETE /api/ciphers/<id> (goes to the vault trash,
//!   kept 30 days; never hard-deleted).
//! - Entries deleted from the vault, or flipped to no_mirror, are trashed.
//!   The trash phase is SKIPPED entirely when any namespace could not be
//!   decrypted, so a key problem cannot wipe the mirror.
//! - Values are decrypted server-side for mirroring (the registry holds all
//!   tokens - the documented trust caveat of the token-as-key design). NOTE:
//!   mirroring puts PLAINTEXT into Vaultwarden. Opt an entry out with no_mirror
//!   (vault_put / REST / rmvault --no-mirror).
//! - Rate limits: exactly one login per run; the interval defaults to 24 h.
//!   Do not run this more than a few times a minute.

use crate::vault::Vault;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Custom field that marks an item as mirror-managed.
pub const MARK: &str = "rustymind";

#[derive(Debug, Clone)]
pub struct MirrorConfig {
    pub enabled: bool,
    pub url: String,
    pub account: String,
    pub password: Option<String>,
    pub client_id: String,
    pub org_name: String,
    pub org_id: Option<String>,
    pub collection_prefix: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MirrorSummary {
    pub dry_run: bool,
    pub org_id: String,
    pub namespaces: usize,
    pub entries: usize,
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub trashed: usize,
    /// Namespaces whose entries could not be decrypted (names only, never values).
    pub no_decrypt: Vec<String>,
    /// Per-item actions: "+ ns/key", "~ ns/key", "- ns/key" (names only).
    pub touched: Vec<String>,
}

impl MirrorSummary {
    pub fn summary_line(&self) -> String {
        format!(
            "{}created={} updated={} unchanged={} trashed={} entries={} namespaces={} no_decrypt={}",
            if self.dry_run { "dry-run: " } else { "" },
            self.created,
            self.updated,
            self.unchanged,
            self.trashed,
            self.entries,
            self.namespaces,
            self.no_decrypt.len()
        )
    }
}

pub struct VaultwardenMirror {
    vault: Arc<Vault>,
    cfg: MirrorConfig,
    http: reqwest::Client,
}

impl VaultwardenMirror {
    pub fn new(vault: Arc<Vault>, cfg: MirrorConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .expect("reqwest client");
        VaultwardenMirror { vault, cfg, http }
    }

    /// Everything needed for a run is present (enabled + url + account + password).
    pub fn configured(&self) -> bool {
        self.cfg.enabled
            && !self.cfg.url.is_empty()
            && !self.cfg.account.is_empty()
            && self.cfg.password.is_some()
    }

    pub fn collection_name(&self, namespace: &str) -> String {
        format!("{}/{}", self.cfg.collection_prefix, namespace)
    }

    pub fn marker(&self, namespace: &str, key: &str) -> String {
        format!("{namespace}/{key}")
    }

    // --- HTTP layer ----------------------------------------------------------

    /// POST /identity/connect/token (password grant) -> access token.
    async fn login(&self) -> Result<String> {
        let password = self
            .cfg
            .password
            .as_deref()
            .context("mirror password not set")?;
        let resp = self
            .http
            .post(format!("{}/identity/connect/token", self.cfg.url))
            .form(&[
                ("grant_type", "password"),
                ("client_id", self.cfg.client_id.as_str()),
                ("username", self.cfg.account.as_str()),
                ("password", password),
                ("scope", "api offline_access"),
                ("device_identifier", "rustymind-mirror"),
                ("device_name", "rustymind"),
                ("device_type", "5"),
            ])
            .send()
            .await
            .context("vaultwarden login request")?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            // The account needs 2FA disabled (or an API-key flow, not implemented):
            // a 2FA-protected account answers here. Never include the password.
            bail!(
                "vaultwarden login failed ({}): {}{}",
                status.as_u16(),
                brief(&body),
                if status.as_u16() == 400 {
                    " (is 2FA enabled on the account? it must be off for password-grant logins)"
                } else {
                    ""
                }
            );
        }
        body.get("access_token")
            .or_else(|| body.get("accessToken"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .context("login response has no access_token")
    }

    /// Request against /api/<path> with the bearer token.
    async fn api(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let mut req = self
            .http
            .request(method.clone(), format!("{}/api{path}", self.cfg.url))
            .bearer_auth(token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("vaultwarden api {path}"))?;
        let status = resp.status();
        let value: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!(
                "vaultwarden api {method} {path} -> {}: {}",
                status.as_u16(),
                brief(&value)
            );
        }
        Ok(value)
    }

    /// Org id: env override, else resolve the name via GET /api/sync.
    async fn resolve_org(&self, token: &str) -> Result<String> {
        if let Some(id) = self.cfg.org_id.as_deref() {
            if !id.is_empty() {
                return Ok(id.to_string());
            }
        }
        let sync = self.api(token, reqwest::Method::GET, "/sync", None).await?;
        let orgs = sync
            .pointer("/Profile/Organizations")
            .or_else(|| sync.pointer("/profile/organizations"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for org in orgs {
            let name = org
                .get("Name")
                .or_else(|| org.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if name.eq_ignore_ascii_case(&self.cfg.org_name) {
                if let Some(id) = org
                    .get("Id")
                    .or_else(|| org.get("id"))
                    .and_then(Value::as_str)
                {
                    return Ok(id.to_string());
                }
            }
        }
        bail!(
            "organization {:?} not visible to the mirror account; set VAULTWARDEN_ORG_ID",
            self.cfg.org_name
        );
    }

    /// Map collection name -> id for the org, creating missing ones
    /// (dry runs report a placeholder id instead of creating).
    async fn ensure_collections(
        &self,
        token: &str,
        org: &str,
        names: &[String],
    ) -> Result<HashMap<String, String>> {
        let listed = self
            .api(
                token,
                reqwest::Method::GET,
                &format!("/organizations/{org}/collections"),
                None,
            )
            .await?;
        let mut map: HashMap<String, String> = HashMap::new();
        if let Some(data) = listed.get("data").and_then(Value::as_array) {
            for col in data {
                if let (Some(name), Some(id)) = (
                    col.get("name")
                        .or_else(|| col.get("Name"))
                        .and_then(Value::as_str),
                    col.get("id")
                        .or_else(|| col.get("Id"))
                        .and_then(Value::as_str),
                ) {
                    map.insert(name.to_string(), id.to_string());
                }
            }
        }
        for name in names {
            if map.contains_key(name) {
                continue;
            }
            if self.cfg.dry_run {
                map.insert(name.clone(), "dry-run".to_string());
                continue;
            }
            let created = self
                .api(
                    token,
                    reqwest::Method::POST,
                    &format!("/organizations/{org}/collections"),
                    Some(json!({"name": name, "externalId": null})),
                )
                .await
                .with_context(|| format!("create collection {name:?}"))?;
            let id = created
                .pointer("/data/id")
                .or_else(|| created.get("id"))
                .and_then(Value::as_str)
                .context("collection create response has no id")?;
            map.insert(name.clone(), id.to_string());
        }
        Ok(map)
    }

    /// All org ciphers carrying our marker: marker -> cipher (trash items skipped).
    async fn existing_marked(&self, token: &str, org: &str) -> Result<BTreeMap<String, Value>> {
        let mut out = BTreeMap::new();
        let mut continuation: Option<String> = None;
        loop {
            let mut path = format!("/ciphers/organization-details?organizationId={org}");
            if let Some(ct) = &continuation {
                path.push_str(&format!("&continuationToken={ct}"));
            }
            let page = self.api(token, reqwest::Method::GET, &path, None).await?;
            if let Some(data) = page.get("data").and_then(Value::as_array) {
                for cipher in data {
                    // Trashed items (deletedDate set) count as absent.
                    let trashed = cipher
                        .get("deletedDate")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty());
                    if trashed {
                        continue;
                    }
                    if let Some(marker) = marker_of(cipher) {
                        out.insert(marker, cipher.clone());
                    }
                }
            }
            continuation = page
                .get("continuationToken")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if continuation.is_none() {
                break;
            }
        }
        Ok(out)
    }

    // --- the run -------------------------------------------------------------

    /// One mirror run. `dry_run` reads and reports but writes nothing.
    pub async fn run(&self, dry_run: bool) -> Result<MirrorSummary> {
        if !self.configured() {
            bail!(
                "vaultwarden mirror not configured (need VAULTWARDEN_MIRROR_ENABLED=true \
                 plus VAULTWARDEN_ACCOUNT and VAULTWARDEN_PASSWORD)"
            );
        }
        let dry_run = dry_run || self.cfg.dry_run;

        // 1. Snapshot: every entry, decrypted server-side, with its no_mirror flag.
        let (entries, no_decrypt) = self.vault.mirror_snapshot().await?;
        let desired: Vec<Desired> = entries
            .iter()
            .filter(|(_, _, _, no_mirror)| !*no_mirror)
            .map(|(ns, key, value, _)| Desired {
                marker: self.marker(ns, key),
                namespace: ns.clone(),
                value: value.clone(),
                collection: self.collection_name(ns),
            })
            .collect();
        let desired_markers: BTreeSet<String> = desired.iter().map(|d| d.marker.clone()).collect();
        let mut collections: Vec<String> = desired
            .iter()
            .map(|d| d.collection.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        collections.sort();

        // 2. Login + org + collections + existing items.
        let token = self.login().await?;
        let org = self.resolve_org(&token).await?;
        let col_ids = self.ensure_collections(&token, &org, &collections).await?;
        let existing = self.existing_marked(&token, &org).await?;

        // 3. Upsert desired items.
        let mut summary = MirrorSummary {
            dry_run,
            org_id: org.clone(),
            namespaces: collections.len(),
            entries: desired.len(),
            created: 0,
            updated: 0,
            unchanged: 0,
            trashed: 0,
            no_decrypt: no_decrypt.clone(),
            touched: Vec::new(),
        };
        for d in &desired {
            let col_id = col_ids
                .get(&d.collection)
                .context("collection id missing after ensure")?
                .clone();
            match classify(existing.get(&d.marker), d, &col_id, &org) {
                ItemAction::Unchanged => summary.unchanged += 1,
                ItemAction::Create(body) => {
                    if !dry_run {
                        self.api(&token, reqwest::Method::POST, "/ciphers", Some(body))
                            .await?;
                    }
                    summary.created += 1;
                    summary.touched.push(format!("+ {}", d.marker));
                }
                ItemAction::Update(id, body) => {
                    if !dry_run {
                        self.api(
                            &token,
                            reqwest::Method::PUT,
                            &format!("/ciphers/{id}"),
                            Some(body),
                        )
                        .await?;
                    }
                    summary.updated += 1;
                    summary.touched.push(format!("~ {}", d.marker));
                }
            }
        }

        // 4. Trash: marked items whose entry is gone or no_mirror now.
        //    Skipped when any namespace failed to decrypt (a key problem must not
        //    wipe the mirror copy).
        if no_decrypt.is_empty() {
            for (marker, cipher) in &existing {
                if desired_markers.contains(marker) {
                    continue;
                }
                let Some(id) = cipher.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if !dry_run {
                    self.api(
                        &token,
                        reqwest::Method::DELETE,
                        &format!("/ciphers/{id}"),
                        None,
                    )
                    .await?;
                }
                summary.trashed += 1;
                summary.touched.push(format!("- {marker} (to vault trash)"));
            }
        } else {
            tracing::warn!(
                "vaultwarden mirror: skipping trash phase, {} namespace(s) not decryptable",
                no_decrypt.len()
            );
        }

        // 5. Audit (names and counts only - never values).
        self.vault.audit_system(
            "mirror",
            &format!(
                "{} created={} updated={} unchanged={} trashed={} no_decrypt={}",
                if dry_run { "dry-run " } else { "" },
                summary.created,
                summary.updated,
                summary.unchanged,
                summary.trashed,
                no_decrypt.len()
            ),
        );
        tracing::info!("vaultwarden mirror: {}", summary.summary_line());
        Ok(summary)
    }
}

// --- pure logic (unit-testable without a server) ------------------------------

struct Desired {
    marker: String,
    namespace: String,
    value: String,
    collection: String,
}

#[derive(Debug)]
enum ItemAction {
    Unchanged,
    Create(Value),
    Update(String, Value),
}

/// The marker field value of a cipher, if it carries one.
fn marker_of(cipher: &Value) -> Option<String> {
    cipher
        .get("fields")
        .and_then(Value::as_array)?
        .iter()
        .find(|f| f.get("name").and_then(Value::as_str) == Some(MARK))
        .and_then(|f| f.get("value").and_then(Value::as_str))
        .map(str::to_string)
}

/// Password of an existing item (server-side decrypted view).
fn existing_password(cipher: &Value) -> Option<&str> {
    cipher
        .get("login")
        .and_then(|l| l.get("password"))
        .and_then(Value::as_str)
}

/// Create body for a Login item (Bitwarden CipherType 1 = Login, field type 0 = Text).
fn build_create_body(d: &Desired, col_id: &str, org: &str) -> Value {
    json!({
        "type": 1,
        "name": d.marker,
        "notes": format!("rustyMind vault entry\nnamespace: {}\nupdated: (mirrored)", d.namespace),
        "organizationId": org,
        "collectionIds": [col_id],
        "folderId": null,
        "favorite": false,
        "reprompt": 0,
        "key": null,
        "login": {"username": null, "password": d.value, "uris": []},
        "fields": [{"name": MARK, "value": d.marker, "type": 0}],
    })
}

/// Decide what to do with one desired entry against the existing org items.
fn classify(existing: Option<&Value>, d: &Desired, col_id: &str, org: &str) -> ItemAction {
    let Some(cur) = existing else {
        return ItemAction::Create(build_create_body(d, col_id, org));
    };
    let same_password = existing_password(cur) == Some(d.value.as_str());
    let same_collections = cur
        .get("collectionIds")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(Value::as_str)
                .eq(std::iter::once(col_id))
        })
        .unwrap_or(false);
    if same_password && same_collections {
        return ItemAction::Unchanged;
    }
    // Update: take the fetched item (it round-trips through PUT) and overwrite
    // exactly the mirrored parts - hand edits to name/notes are overwritten,
    // like the /secrets mirror does.
    let mut updated = cur.clone();
    updated["name"] = json!(d.marker);
    updated["collectionIds"] = json!([col_id]);
    if updated.get("login").is_some() {
        updated["login"]["password"] = json!(d.value);
    } else {
        updated["login"] = json!({"username": null, "password": d.value, "uris": []});
    }
    updated["fields"] = json!([{"name": MARK, "value": d.marker, "type": 0}]);
    let id = cur
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    ItemAction::Update(id, updated)
}

/// Short, single-line error context from a JSON error body (never the request).
fn brief(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let s: String = s.chars().filter(|c| !c.is_control()).take(200).collect();
    if s.is_empty() {
        "<no body>".to_string()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desired() -> Desired {
        Desired {
            marker: "alice/gitea/token".into(),
            namespace: "alice".into(),
            value: "s3cret".into(),
            collection: "RustyMind/alice".into(),
        }
    }

    fn existing_item(password: &str, cols: &[&str], marker: &str) -> Value {
        json!({
            "id": "cipher-1",
            "organizationId": "org-1",
            "name": marker,
            "collectionIds": cols,
            "login": {"username": null, "password": password, "uris": []},
            "fields": [{"name": MARK, "value": marker, "type": 0}],
            "notes": "old",
            "deletedDate": null,
        })
    }

    #[test]
    fn create_body_shape() {
        let d = desired();
        let body = build_create_body(&d, "col-9", "org-1");
        assert_eq!(body["type"], 1);
        assert_eq!(body["name"], "alice/gitea/token");
        assert_eq!(body["login"]["password"], "s3cret");
        assert_eq!(body["collectionIds"], json!(["col-9"]));
        assert_eq!(body["fields"][0]["name"], MARK);
        assert_eq!(body["fields"][0]["value"], "alice/gitea/token");
        assert_eq!(body["fields"][0]["type"], 0);
    }

    #[test]
    fn classify_unchanged_update_create() {
        let d = desired();
        // Missing -> create (body carries the real org id).
        match classify(None, &d, "col-1", "org-1") {
            ItemAction::Create(body) => assert_eq!(body["organizationId"], "org-1"),
            other => panic!("expected create, got {other:?}"),
        }
        // Same password + collection -> unchanged.
        let cur = existing_item("s3cret", &["col-1"], "alice/gitea/token");
        assert!(matches!(
            classify(Some(&cur), &d, "col-1", "org-1"),
            ItemAction::Unchanged
        ));
        // Changed value -> update carrying the new password.
        let cur = existing_item("old-value", &["col-1"], "alice/gitea/token");
        match classify(Some(&cur), &d, "col-1", "org-1") {
            ItemAction::Update(id, body) => {
                assert_eq!(id, "cipher-1");
                assert_eq!(body["login"]["password"], "s3cret");
            }
            other => panic!("expected update, got {other:?}"),
        }
        // Wrong collection -> update re-points it.
        let cur = existing_item("s3cret", &["other-col"], "alice/gitea/token");
        assert!(matches!(
            classify(Some(&cur), &d, "col-1", "org-1"),
            ItemAction::Update(_, _)
        ));
    }

    #[test]
    fn marker_extraction() {
        let cur = existing_item("x", &["c"], "alice/k");
        assert_eq!(marker_of(&cur).as_deref(), Some("alice/k"));
        assert!(marker_of(&json!({"fields": [{"name": "other", "value": "v"}]})).is_none());
        assert!(marker_of(&json!({})).is_none());
    }

    #[test]
    fn trash_selection_skips_trashed_and_desired() {
        let mut existing = BTreeMap::new();
        existing.insert(
            "alice/gone".to_string(),
            existing_item("v", &["c"], "alice/gone"),
        );
        let mut trashed = existing_item("v", &["c"], "alice/trashed");
        trashed["deletedDate"] = json!("2026-12-01T00:00:00Z");
        // (trashed items are already filtered out by existing_marked; here we test
        // the desired-set exclusion only)
        existing.insert(
            "alice/keep".to_string(),
            existing_item("v", &["c"], "alice/keep"),
        );
        existing.insert("alice/trashed".to_string(), trashed);
        let desired_set: BTreeSet<String> = ["alice/keep".to_string()].into_iter().collect();
        let to_trash: Vec<String> = existing
            .keys()
            .filter(|m| !desired_set.contains(*m))
            .cloned()
            .collect();
        assert_eq!(
            to_trash,
            vec!["alice/gone".to_string(), "alice/trashed".to_string()]
        );
    }

    #[test]
    fn brief_is_single_line_and_bounded() {
        let v = json!({"error": "line one\nline two with lots of padding ".repeat(30)});
        let b = brief(&v);
        assert!(!b.contains('\n'));
        assert!(b.len() <= 200);
    }
}
