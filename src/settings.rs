//! Runtime settings: the choices an operator makes (modules, bundles, write repositories, host
//! rules, sign-in, throttling) live in a persistent settings file that the CLI and the web GUI
//! edit, instead of in environment variables.
//!
//! Layers, strongest first: the settings file, the process environment, the built-in default.
//! The environment stays the place for deployment plumbing (ports, paths, URLs) and secrets; a
//! key can still be set there, and the file overrides it only for the keys that were edited.
//!
//! The file is a thin overlay on the environment: its values are read by the same code that
//! reads the environment (`config::env_str` asks [`overlay_get`] first), so a value means the same
//! thing wherever it comes from. A change is validated by building the complete configuration
//! from the candidate values; if that fails it is refused and never saved. Most settings apply at
//! once (they live in [`crate::config::Live`]); the few that cannot (`MODULES`, `UI_ENABLED`) are
//! marked as needing a restart. Editing the file by hand works too and is picked up within
//! seconds, which is also the way out if a setting ever locks you out.

use crate::config::{Config, Live, LiveSettings};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Comma separated on the command line, a JSON array in the file.
    List,
    Int,
    Bool,
    Str,
}

pub struct KeyDef {
    pub name: &'static str,
    pub kind: Kind,
    /// Needs a restart to take effect.
    pub restart: bool,
    /// The built-in default, in the same form as an environment value.
    pub default: &'static str,
    pub doc: &'static str,
}

const fn key(
    name: &'static str,
    kind: Kind,
    restart: bool,
    default: &'static str,
    doc: &'static str,
) -> KeyDef {
    KeyDef {
        name,
        kind,
        restart,
        default,
        doc,
    }
}

/// Every setting that can be edited at run time. Secrets are not here: they stay in the
/// environment (or a secrets file) and are never shown or stored by this mechanism.
pub const KEYS: &[KeyDef] = &[
    key("MODULES", Kind::List, true, "", "Modules this instance serves (kb-read, kb-write, dist, agent-config, agent-config-write, mirror, admin). Empty = all. The removed vault name is disabled."),
    key("UI_ENABLED", Kind::Bool, true, "true", "Serve the web GUI at /ui."),
    key("WRITE_REPOS", Kind::List, false, "", "Repositories the knowledge-base write tools may commit to. A user also needs the repository in their own write_repos."),
    key("MIRROR_HOSTS", Kind::List, false, "", "Hosts that may reach the kb git mirror. Empty = every allowed host."),
    key("VAULT_HOSTS", Kind::List, false, "", "Legacy alias for MIRROR_HOSTS; used only when MIRROR_HOSTS is absent."),
    key("ADMIN_HOSTS", Kind::List, false, "", "Hosts that may reach the admin module. Empty = the mirror hosts."),
    key("TRUSTED_PROXIES", Kind::List, false, "loopback,private", "Proxies (address ranges, or the keywords loopback and private) whose X-Forwarded-For header is believed; a request from anywhere else is attributed to the address it came from."),
    key("ADMIN_ALLOWED_CIDRS", Kind::List, false, "", "When set, the admin module is served only to client addresses in these ranges (203.0.113.0/24, 2001:db8::/32 or a single address). Empty = no address rule."),
    key("MIRROR_ALLOWED_CIDRS", Kind::List, false, "", "When set, the kb git mirror is served only to client addresses in these ranges. Empty = no address rule."),
    key("VAULT_ALLOWED_CIDRS", Kind::List, false, "", "Legacy alias for MIRROR_ALLOWED_CIDRS; used only when the new name is absent."),
    key("ADMIN_REQUIRE_SESSION", Kind::Bool, false, "false", "The admin module accepts only a signed-in OpenID Connect session (with its step-up), not a token. Needs sign-in to be configured."),
    key("AGENT_CONFIG_REPO", Kind::Str, false, "", "Repository (owner/repo) with rules/agents.md, hosts/<host>.md and skills/<name>/ that the agent-config module serves. Empty = the module is not served."),
    key("DIST_BUNDLES", Kind::List, false, "", "File bundles the dist module serves, as name=owner/repo[:path]."),
    key("DIST_MAX_FILE_BYTES", Kind::Int, false, "2097152", "Largest single file the dist module serves."),
    key("DIST_MAX_BUNDLE_BYTES", Kind::Int, false, "20971520", "Largest bundle the dist module serves."),
    key("AUTH_FAIL_LIMIT", Kind::Int, false, "20", "Failed authentications per client address before it is blocked (0 = no limit)."),
    key("AUTH_FAIL_WINDOW_SECONDS", Kind::Int, false, "300", "Window for AUTH_FAIL_LIMIT, in seconds."),
    key("OIDC_ISSUER", Kind::Str, false, "", "Issuer URL of the OpenID Connect provider. Setting it switches sign-in on."),
    key("OIDC_CLIENT_ID", Kind::Str, false, "", "Client id registered for rustyMind at the provider."),
    key("OIDC_REDIRECT_URL", Kind::Str, false, "", "Where the provider sends the browser back: https://<host>/auth/callback."),
    key("OIDC_SCOPES", Kind::List, false, "openid,email", "Scopes to request (openid is always added)."),
    key("OIDC_REQUIRE_AMR", Kind::List, false, "", "Accept a login only when the ID token's amr contains one of these."),
    key("OIDC_REQUIRE_ACR", Kind::List, false, "", "Accept a login only when the ID token's acr is one of these."),
    key("OIDC_SESSION_SECONDS", Kind::Int, false, "28800", "Session lifetime in seconds."),
    key("OIDC_IDLE_SECONDS", Kind::Int, false, "1800", "Idle timeout in seconds."),
    key("OIDC_STEPUP_SECONDS", Kind::Int, false, "600", "A session may change access or mint access only this long after it authenticated (0 = off)."),
    key("OIDC_FORCE_LOGIN", Kind::Bool, false, "false", "Authenticate afresh at the provider on every sign-in."),
    key("OIDC_ALLOW_INSECURE_ISSUER", Kind::Bool, false, "false", "Allow an http:// issuer that is not localhost (test providers only)."),
];

/// Settings that decide who gets in, how, and from where. Changing them is a human decision:
/// they need a signed-in session even while a token holds an elevation.
pub fn session_only(name: &str) -> bool {
    name.starts_with("OIDC_")
        || name.starts_with("AUTH_FAIL_")
        || matches!(
            name,
            "MODULES"
                | "MIRROR_HOSTS"
                | "VAULT_HOSTS"
                | "ADMIN_HOSTS"
                | "ADMIN_ALLOWED_CIDRS"
                | "MIRROR_ALLOWED_CIDRS"
                | "VAULT_ALLOWED_CIDRS"
                | "TRUSTED_PROXIES"
                | "ADMIN_REQUIRE_SESSION"
        )
}

pub fn def(name: &str) -> Option<&'static KeyDef> {
    KEYS.iter().find(|k| k.name == name)
}

// --- the overlay the config reader consults -------------------------------------------------

fn overlay() -> &'static RwLock<HashMap<String, String>> {
    static O: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();
    O.get_or_init(|| RwLock::new(HashMap::new()))
}

/// The settings-file value of `key` in environment form, when the file sets it. `WRITE_REPO`
/// (the single-repository alias) is switched off while the file sets `WRITE_REPOS`, so the file
/// is the whole truth for that setting.
pub fn overlay_get(key: &str) -> Option<String> {
    let o = overlay().read().unwrap();
    if key == "WRITE_REPO" && o.contains_key("WRITE_REPOS") {
        return Some(String::new());
    }
    o.get(key).cloned()
}

fn set_overlay(map: HashMap<String, String>) {
    *overlay().write().unwrap() = map;
}

// --- value forms ----------------------------------------------------------------------------

/// A JSON value in the form the environment reader expects.
fn to_env_string(d: &KeyDef, v: &Value) -> Result<String, String> {
    match (d.kind, v) {
        (Kind::List, Value::Array(a)) => {
            let mut items = Vec::new();
            for x in a {
                items.push(
                    x.as_str()
                        .ok_or_else(|| format!("{}: list entries must be strings", d.name))?
                        .trim()
                        .to_string(),
                );
            }
            if items.iter().any(|i| i.contains(',')) {
                return Err(format!("{}: an entry cannot contain a comma", d.name));
            }
            Ok(items.join(","))
        }
        (Kind::List, Value::String(s)) => Ok(s.clone()),
        (Kind::Int, Value::Number(n)) => n
            .as_u64()
            .map(|n| n.to_string())
            .ok_or_else(|| format!("{}: must be a whole number of zero or more", d.name)),
        (Kind::Bool, Value::Bool(b)) => Ok(b.to_string()),
        (Kind::Str, Value::String(s)) => Ok(s.clone()),
        _ => Err(format!("{}: expected a {:?}", d.name, d.kind)),
    }
}

/// Parse text typed by a person (CLI, GUI) into the JSON value to store.
pub fn parse_input(d: &KeyDef, input: &str) -> Result<Value, String> {
    let t = input.trim();
    match d.kind {
        Kind::List => Ok(Value::Array(
            t.split(',')
                .map(|x| x.trim())
                .filter(|x| !x.is_empty())
                .map(|x| Value::String(x.to_string()))
                .collect(),
        )),
        Kind::Int => t
            .parse::<u64>()
            .map(|n| Value::Number(n.into()))
            .map_err(|_| format!("{}: {t:?} is not a whole number of zero or more", d.name)),
        Kind::Bool => match t.to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Value::Bool(true)),
            "0" | "false" | "no" | "off" => Ok(Value::Bool(false)),
            _ => Err(format!("{}: {t:?} is not true or false", d.name)),
        },
        Kind::Str => Ok(Value::String(t.to_string())),
    }
}

/// Accept either text or an already typed JSON value (the tools take both).
pub fn coerce(d: &KeyDef, v: &Value) -> Result<Value, String> {
    match v {
        Value::String(s) => parse_input(d, s),
        other => {
            to_env_string(d, other)?;
            Ok(other.clone())
        }
    }
}

// --- the file --------------------------------------------------------------------------------

pub fn default_path(audit_db: &str) -> String {
    let dir = Path::new(audit_db)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    if dir.is_empty() {
        "settings.json".to_string()
    } else {
        format!("{dir}/settings.json")
    }
}

/// The path chosen by the environment alone (read before the configuration exists).
pub fn path_from_env() -> String {
    let explicit = std::env::var("SETTINGS_FILE").unwrap_or_default();
    if !explicit.trim().is_empty() {
        return explicit.trim().to_string();
    }
    let db = std::env::var("AUDIT_DB").unwrap_or_default();
    let db = if db.trim().is_empty() {
        std::env::var("VAULT_DB").unwrap_or_default()
    } else {
        db
    };
    let db = if db.trim().is_empty() {
        "/data/vault.sqlite3"
    } else {
        db.trim()
    };
    default_path(db)
}

fn read_file(path: &Path) -> Result<Map<String, Value>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    v.get("settings")
        .and_then(|s| s.as_object().cloned())
        .ok_or_else(|| format!("{}: expected {{\"settings\": {{...}}}}", path.display()))
}

fn write_file(path: &Path, map: &Map<String, Value>) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let body = serde_json::to_string_pretty(&serde_json::json!({"version": 1, "settings": map}))
        .map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| {
            format!(
                "the settings file {} is not writable ({e}); make its directory writable, or edit the file by hand",
                path.display()
            )
        })?;
    f.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| format!("replace {}: {e}", path.display()))
}

/// Turn the file's typed values into the overlay, ignoring keys that are not settings.
fn overlay_from(map: &Map<String, Value>) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for (k, v) in map {
        let Some(d) = def(k) else {
            tracing::warn!("settings file: ignoring unknown key {k:?}");
            continue;
        };
        out.insert(k.clone(), to_env_string(d, v)?);
    }
    Ok(out)
}

/// Load the file into the overlay. Called once, before the configuration is built.
pub fn init(path: &str) -> Result<(), String> {
    let map = read_file(Path::new(path))?;
    set_overlay(overlay_from(&map)?);
    if !map.is_empty() {
        tracing::info!(
            "settings file {path}: {} setting(s) override the environment",
            map.len()
        );
    }
    Ok(())
}

// --- the store -------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SettingView {
    pub name: &'static str,
    pub kind: Kind,
    /// The value in effect, in environment form (lists comma separated).
    pub value: String,
    /// `file`, `env` or `default`.
    pub source: &'static str,
    pub default: &'static str,
    pub restart: bool,
    pub pending_restart: bool,
    /// Changing it needs a signed-in session, even for a token with an elevation.
    pub session_only: bool,
    pub doc: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub key: String,
    pub restart_required: bool,
}

struct Inner {
    file: Map<String, Value>,
    mtime: Option<SystemTime>,
}

pub struct Settings {
    path: PathBuf,
    live: Live,
    /// The values of the restart-only settings when the service started.
    running: HashMap<&'static str, String>,
    inner: Mutex<Inner>,
}

fn env_value(name: &str) -> String {
    // The process environment alone (the overlay is applied on top elsewhere).
    std::env::var(name).unwrap_or_default().trim().to_string()
}

fn effective(name: &str) -> String {
    match overlay_get(name) {
        Some(v) => v,
        None => env_value(name),
    }
}

impl Settings {
    pub fn new(path: &str, live: Live) -> Settings {
        let p = PathBuf::from(path);
        let mtime = std::fs::metadata(&p).and_then(|m| m.modified()).ok();
        let file = read_file(&p).unwrap_or_default();
        let running = KEYS
            .iter()
            .filter(|k| k.restart)
            .map(|k| (k.name, effective(k.name)))
            .collect();
        Settings {
            path: p,
            live,
            running,
            inner: Mutex::new(Inner { file, mtime }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn writable(&self) -> bool {
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
        let probe = dir.unwrap_or_else(|| Path::new("."));
        if self.path.exists() {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&self.path)
                .is_ok()
                && probe.exists()
        } else {
            let t = probe.join(".settings-probe");
            let ok = std::fs::write(&t, b"").is_ok();
            let _ = std::fs::remove_file(&t);
            ok
        }
    }

    /// Build the whole configuration from `candidate` (as the overlay) to prove it is valid;
    /// the previous overlay is restored unless `keep` and the build succeeded.
    fn try_candidate(
        &self,
        candidate: &Map<String, Value>,
        keep: bool,
    ) -> Result<LiveSettings, String> {
        let new_overlay = overlay_from(candidate)?;
        let previous = overlay().read().unwrap().clone();
        set_overlay(new_overlay);
        let built = Config::from_env()
            .map(|_| ())
            .and_then(|_| LiveSettings::from_env())
            .map_err(|e| format!("{e:#}"));
        match built {
            Ok(live) if keep => Ok(live),
            Ok(live) => {
                set_overlay(previous);
                Ok(live)
            }
            Err(e) => {
                set_overlay(previous);
                Err(e)
            }
        }
    }

    fn commit(
        &self,
        inner: &mut Inner,
        new_file: Map<String, Value>,
        check: &dyn Fn(&LiveSettings) -> Result<(), String>,
    ) -> Result<(), String> {
        let live = self.try_candidate(&new_file, true)?;
        if let Err(e) = check(&live) {
            // Valid, but the caller does not want it: go back to what was in effect.
            let _ = self.try_candidate(&inner.file, true);
            return Err(e);
        }
        if let Err(e) = write_file(&self.path, &new_file) {
            // Not saved: go back to what was in effect.
            let _ = self.try_candidate(&inner.file, true);
            return Err(e);
        }
        inner.mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        inner.file = new_file;
        self.live.set(live);
        Ok(())
    }

    fn restart_needed(&self, name: &str) -> bool {
        def(name).is_some_and(|d| d.restart)
            && self
                .running
                .get(name)
                .is_some_and(|r| *r != effective(name))
    }

    /// Set one setting. `value` is text from a person or an already typed JSON value.
    pub fn set(
        &self,
        name: &str,
        value: &Value,
        check: &dyn Fn(&LiveSettings) -> Result<(), String>,
    ) -> Result<Change, String> {
        let d = def(name).ok_or_else(|| format!("{name} is not an editable setting"))?;
        let typed = coerce(d, value)?;
        let mut inner = self.inner.lock().unwrap();
        let mut file = inner.file.clone();
        file.insert(name.to_string(), typed);
        self.commit(&mut inner, file, check)?;
        Ok(Change {
            key: name.to_string(),
            restart_required: self.restart_needed(name),
        })
    }

    /// Remove the file's value: the environment (or the default) applies again.
    pub fn unset(
        &self,
        name: &str,
        check: &dyn Fn(&LiveSettings) -> Result<(), String>,
    ) -> Result<Change, String> {
        def(name).ok_or_else(|| format!("{name} is not an editable setting"))?;
        let mut inner = self.inner.lock().unwrap();
        let mut file = inner.file.clone();
        file.remove(name);
        self.commit(&mut inner, file, check)?;
        Ok(Change {
            key: name.to_string(),
            restart_required: self.restart_needed(name),
        })
    }

    /// Pick up a hand edit of the file. An invalid file is ignored (and logged); the settings
    /// in effect stay as they were.
    pub fn reload_if_changed(&self) {
        let mut inner = self.inner.lock().unwrap();
        let mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        if mtime == inner.mtime {
            return;
        }
        inner.mtime = mtime;
        let file = match read_file(&self.path) {
            Ok(f) => f,
            Err(e) => {
                tracing::error!("settings file not reloaded: {e}");
                return;
            }
        };
        match self.try_candidate(&file, true) {
            Ok(live) => {
                inner.file = file;
                self.live.set(live);
                tracing::info!("settings file changed on disk: reloaded");
            }
            Err(e) => {
                let _ = self.try_candidate(&inner.file, true);
                tracing::error!(
                    "settings file not applied ({e}); the previous settings stay in effect"
                );
            }
        }
    }

    /// Every editable setting with its value, where the value comes from, and whether a
    /// restart is pending.
    pub fn view(&self, cfg: &Config) -> Vec<SettingView> {
        self.reload_if_changed();
        let inner = self.inner.lock().unwrap();
        let shown: HashMap<&str, String> = cfg
            .describe()
            .into_iter()
            .map(|(n, v, _, _)| (n, v))
            .collect();
        KEYS.iter()
            .map(|d| {
                let source = if inner.file.contains_key(d.name) {
                    "file"
                } else if !env_value(d.name).is_empty() {
                    "env"
                } else {
                    "default"
                };
                let value = if d.restart {
                    effective(d.name)
                } else {
                    shown.get(d.name).cloned().unwrap_or_default()
                };
                SettingView {
                    name: d.name,
                    kind: d.kind,
                    value: if value.is_empty() && source == "default" {
                        d.default.to_string()
                    } else {
                        value
                    },
                    source,
                    default: d.default,
                    restart: d.restart,
                    pending_restart: self.restart_needed(d.name),
                    session_only: session_only(d.name),
                    doc: d.doc,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_values_round_trip_through_the_environment_form() {
        let list = def("WRITE_REPOS").unwrap();
        assert_eq!(
            parse_input(list, " a/b , c/d ,").unwrap(),
            serde_json::json!(["a/b", "c/d"])
        );
        assert_eq!(
            to_env_string(list, &serde_json::json!(["a/b", "c/d"])).unwrap(),
            "a/b,c/d"
        );
        assert_eq!(parse_input(list, "").unwrap(), serde_json::json!([]));
        assert!(
            to_env_string(list, &serde_json::json!(["a,b"])).is_err(),
            "a comma would split the entry"
        );
        assert!(to_env_string(list, &serde_json::json!([1])).is_err());
        let int = def("OIDC_STEPUP_SECONDS").unwrap();
        assert_eq!(parse_input(int, "600").unwrap(), serde_json::json!(600));
        assert!(parse_input(int, "-1").is_err() && parse_input(int, "soon").is_err());
        let b = def("OIDC_FORCE_LOGIN").unwrap();
        assert_eq!(parse_input(b, "Yes").unwrap(), serde_json::json!(true));
        assert!(parse_input(b, "maybe").is_err());
        assert_eq!(
            coerce(b, &serde_json::json!("off")).unwrap(),
            serde_json::json!(false),
            "text is parsed"
        );
        assert_eq!(
            coerce(b, &serde_json::json!(true)).unwrap(),
            serde_json::json!(true),
            "typed is kept"
        );
        assert!(
            coerce(int, &serde_json::json!(true)).is_err(),
            "wrong type is refused"
        );
    }

    #[test]
    fn every_key_is_a_known_variable_and_none_is_a_secret() {
        let cfg_src = include_str!("config.rs");
        for k in KEYS {
            assert!(
                cfg_src.contains(&format!("\"{}\"", k.name)),
                "{} is not read by config.rs",
                k.name
            );
            assert!(
                !k.name.contains("SECRET")
                    && !k.name.contains("TOKEN")
                    && !k.name.contains("PASSWORD"),
                "{} looks like a secret",
                k.name
            );
        }
        let mut names: Vec<_> = KEYS.iter().map(|k| k.name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), KEYS.len(), "duplicate key");
    }

    #[test]
    fn the_default_path_sits_next_to_the_audit_database() {
        assert_eq!(default_path("/data/audit.sqlite3"), "/data/settings.json");
        assert_eq!(default_path("audit.sqlite3"), "settings.json");
        assert_eq!(default_path("/data/vault.sqlite3"), "/data/settings.json");
    }

    #[test]
    fn the_write_repo_alias_is_overridden_by_the_file() {
        let _g = TEST_LOCK.lock().unwrap();
        set_overlay(HashMap::from([(
            "WRITE_REPOS".to_string(),
            "a/b".to_string(),
        )]));
        assert_eq!(overlay_get("WRITE_REPO").as_deref(), Some(""));
        assert_eq!(overlay_get("WRITE_REPOS").as_deref(), Some("a/b"));
        set_overlay(HashMap::new());
        assert_eq!(overlay_get("WRITE_REPO"), None);
    }

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rm-settings-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn base_env() {
        // SAFETY: only these tests change these variables, and they hold TEST_LOCK.
        unsafe {
            std::env::set_var("GITEA_TOKEN", "t");
            std::env::set_var("GIT_REPOS", "acme/kb-main");
        }
    }

    #[test]
    fn set_validates_persists_applies_and_unset_goes_back() {
        let _g = TEST_LOCK.lock().unwrap();
        base_env();
        set_overlay(HashMap::new());
        let dir = scratch("set");
        let path = dir.join("settings.json");
        let live = Live::new(LiveSettings::from_env().unwrap());
        let s = Settings::new(path.to_str().unwrap(), live.clone());
        assert_eq!(live.get().auth_fail_limit, 20);
        // a good value: applied at once and saved
        let c = s
            .set("AUTH_FAIL_LIMIT", &serde_json::json!("5"), &|_| Ok(()))
            .unwrap();
        assert!(!c.restart_required);
        assert_eq!(live.get().auth_fail_limit, 5);
        let saved: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved["settings"]["AUTH_FAIL_LIMIT"], 5);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // a bad value (a bundle spec that does not parse) is refused and nothing changes
        assert!(s
            .set(
                "DIST_BUNDLES",
                &serde_json::json!("not-a-spec"),
                &|_| Ok(())
            )
            .unwrap_err()
            .contains("DIST_BUNDLES"));
        assert!(live.get().dist_bundles.is_empty());
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("DIST_BUNDLES"));
        // a half OIDC configuration is refused as a whole
        assert!(s
            .set(
                "OIDC_ISSUER",
                &serde_json::json!("https://idp.example.com"),
                &|_| Ok(())
            )
            .unwrap_err()
            .contains("OIDC_CLIENT_ID"));
        assert!(live.get().oidc.is_none());
        // a list, then the whole set of OIDC values one after another is not possible alone; set bundles instead
        s.set(
            "DIST_BUNDLES",
            &serde_json::json!("skills=acme/cfg:skills"),
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(live.get().dist_bundles[0].name, "skills");
        // restart-only: saved, flagged
        let m = s
            .set("MODULES", &serde_json::json!("kb-read"), &|_| Ok(()))
            .unwrap();
        assert!(m.restart_required, "MODULES needs a restart");
        // a check that refuses leaves everything as it was
        assert!(s
            .set(
                "AUTH_FAIL_LIMIT",
                &serde_json::json!(99),
                &|l| if l.auth_fail_limit == 99 {
                    Err("no".into())
                } else {
                    Ok(())
                }
            )
            .is_err());
        assert_eq!(live.get().auth_fail_limit, 5);
        // unknown key
        assert!(s
            .set("GITEA_TOKEN", &serde_json::json!("x"), &|_| Ok(()))
            .unwrap_err()
            .contains("not an editable"));
        // unset returns to the default
        s.unset("AUTH_FAIL_LIMIT", &|_| Ok(())).unwrap();
        assert_eq!(live.get().auth_fail_limit, 20);
        let view = s.view(&Config::from_env().unwrap());
        let by: HashMap<_, _> = view.iter().map(|v| (v.name, v)).collect();
        assert_eq!(by["DIST_BUNDLES"].source, "file");
        assert_eq!(by["AUTH_FAIL_LIMIT"].source, "default");
        assert_eq!(by["AUTH_FAIL_LIMIT"].value, "20");
        assert!(by["MODULES"].pending_restart);
        assert!(!by["UI_ENABLED"].pending_restart);
        set_overlay(HashMap::new());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn who_gets_in_settings_are_session_only() {
        for k in [
            "OIDC_ISSUER",
            "OIDC_CLIENT_ID",
            "AUTH_FAIL_LIMIT",
            "ADMIN_HOSTS",
            "MIRROR_HOSTS",
            "VAULT_HOSTS",
            "MIRROR_ALLOWED_CIDRS",
            "VAULT_ALLOWED_CIDRS",
            "ADMIN_REQUIRE_SESSION",
            "TRUSTED_PROXIES",
            "MODULES",
        ] {
            assert!(session_only(k), "{k} must be session-only");
        }
        assert!(!session_only("WRITE_REPOS"));
        // every name the rule mentions is a real key, so a rename cannot silently drop it
        for k in [
            "MODULES",
            "MIRROR_HOSTS",
            "VAULT_HOSTS",
            "ADMIN_HOSTS",
            "ADMIN_ALLOWED_CIDRS",
            "MIRROR_ALLOWED_CIDRS",
            "VAULT_ALLOWED_CIDRS",
            "TRUSTED_PROXIES",
            "ADMIN_REQUIRE_SESSION",
        ] {
            assert!(def(k).is_some() || k == "MODULES", "{k} is not a setting");
        }
    }

    #[test]
    fn a_hand_edit_is_picked_up_and_a_broken_file_is_ignored() {
        let _g = TEST_LOCK.lock().unwrap();
        base_env();
        set_overlay(HashMap::new());
        let dir = scratch("reload");
        let path = dir.join("settings.json");
        let live = Live::new(LiveSettings::from_env().unwrap());
        let s = Settings::new(path.to_str().unwrap(), live.clone());
        s.set("AUTH_FAIL_LIMIT", &serde_json::json!(7), &|_| Ok(()))
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&path, r#"{"settings": {"AUTH_FAIL_LIMIT": 9}}"#).unwrap();
        // make sure the modification time differs even on coarse clocks
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() + std::time::Duration::from_secs(5))
            .unwrap();
        s.reload_if_changed();
        assert_eq!(live.get().auth_fail_limit, 9, "the hand edit applied");
        std::fs::write(&path, "{ this is not json").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() + std::time::Duration::from_secs(10))
            .unwrap();
        s.reload_if_changed();
        assert_eq!(
            live.get().auth_fail_limit,
            9,
            "a broken file leaves the settings in effect"
        );
        std::fs::write(&path, r#"{"settings": {"DIST_BUNDLES": ["bad"]}}"#).unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() + std::time::Duration::from_secs(15))
            .unwrap();
        s.reload_if_changed();
        assert_eq!(
            live.get().auth_fail_limit,
            9,
            "an invalid value is not applied"
        );
        assert!(live.get().dist_bundles.is_empty());
        set_overlay(HashMap::new());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
