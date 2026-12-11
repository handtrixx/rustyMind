//! Configuration from environment variables (no secrets in files).

use std::env;

fn env_str(key: &str, default: &str) -> String {
    let v = env::var(key).unwrap_or_default();
    let v = v.trim();
    if v.is_empty() {
        default.to_string()
    } else {
        v.to_string()
    }
}

/// Does a `Host` header value match one of `allowed` ("host" or "host:port" entries,
/// case-insensitive; a port-less entry matches any port)?
pub fn host_matches(host_header: &str, allowed: &[String]) -> bool {
    let host = host_header.trim().to_lowercase();
    let host_no_port = match host.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => h.to_string(),
        _ => host.clone(),
    };
    allowed.iter().any(|a| {
        let a = a.to_lowercase();
        a == host || a == host_no_port
    })
}

fn env_list(key: &str, default: &str) -> Vec<String> {
    env_str(key, default)
        .split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn env_u64(key: &str, default: u64) -> u64 {
    env_str(key, "").parse().unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match env_str(key, "").to_lowercase().as_str() {
        "" => default,
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    env_str(key, "").parse().unwrap_or(default)
}

fn env_f32(key: &str, default: f32) -> f32 {
    env_str(key, "").parse().unwrap_or(default)
}

/// The OIDC settings, or None when `OIDC_ISSUER` is unset. Half a configuration is an error.
fn oidc_from_env() -> anyhow::Result<Option<crate::oidc::OidcSettings>> {
    let issuer = env_str("OIDC_ISSUER", "");
    if issuer.is_empty() {
        return Ok(None);
    }
    let client_id = env_str("OIDC_CLIENT_ID", "");
    let redirect_url = env_str("OIDC_REDIRECT_URL", "");
    if client_id.is_empty() || redirect_url.is_empty() {
        anyhow::bail!("OIDC_ISSUER is set: OIDC_CLIENT_ID and OIDC_REDIRECT_URL are required too");
    }
    let allow_insecure_issuer = env_bool("OIDC_ALLOW_INSECURE_ISSUER", false);
    if !(issuer.starts_with("https://")
        || issuer.starts_with("http://localhost")
        || issuer.starts_with("http://127.0.0.1")
        || allow_insecure_issuer)
    {
        anyhow::bail!(
            "OIDC_ISSUER must be https (set OIDC_ALLOW_INSECURE_ISSUER=true only for a test IdP)"
        );
    }
    let secret = env_str("OIDC_CLIENT_SECRET", "");
    let mut scopes = env_list("OIDC_SCOPES", "openid,email");
    if !scopes.iter().any(|s| s == "openid") {
        scopes.insert(0, "openid".to_string());
    }
    Ok(Some(crate::oidc::OidcSettings {
        issuer: issuer.trim_end_matches('/').to_string(),
        client_id,
        client_secret: if secret.is_empty() {
            None
        } else {
            Some(secret)
        },
        redirect_url,
        scopes,
        require_amr: env_list("OIDC_REQUIRE_AMR", ""),
        require_acr: env_list("OIDC_REQUIRE_ACR", ""),
        session_secs: env_u64("OIDC_SESSION_SECONDS", 8 * 3600),
        idle_secs: env_u64("OIDC_IDLE_SECONDS", 1800),
        stepup_secs: env_u64("OIDC_STEPUP_SECONDS", 600),
        allow_insecure_issuer,
        force_login: env_bool("OIDC_FORCE_LOGIN", false),
    }))
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    // --- Git source (Gitea) ---
    pub gitea_url: String,
    pub gitea_token: String,
    pub git_repos: Vec<String>,
    pub git_ref: String,
    pub git_prefix: String,
    // --- Write point (single writer for the kb; disabled when unset) ---
    /// Token for writes. Separate from the read token so the read path can stay
    /// read-only forever. Unset => all write tools refuse.
    pub write_gitea_token: Option<String>,
    /// The one repo write tools may touch (e.g. "acme/kb-main"). Unset => writes disabled.
    /// Repositories the write tools may commit to (`WRITE_REPOS`; the single-repo alias
    /// `WRITE_REPO` is still read). A user also needs the repository in their `write_repos`.
    pub write_repos: Vec<String>,
    // --- Embeddings (any OpenAI-compatible endpoint) ---
    pub embed_url: String,
    /// Optional Bearer key for the embeddings endpoint (the deployed Python client
    /// sends it; the Gitea repo copy had drifted without it).
    pub embed_api_key: Option<String>,
    pub embed_model: String,
    pub embed_dim: usize,
    pub embed_batch: usize,
    // --- Store ---
    pub redis_url: String,
    // --- Indexer ---
    pub poll_seconds: u64,
    /// Weight of the BM25 ranking relative to the vector ranking in the fusion
    /// (0 disables text search).
    pub text_weight: f32,
    pub max_chunk_chars: usize,
    // --- Serving ---
    pub mcp_path: String,
    /// Users registry (JSON: name/token/collections/write_repos/admin). A secret file.
    pub users_file: String,
    /// SQLite file for the vault + audit tables.
    pub vault_db: String,
    pub allowed_hosts: Vec<String>,
    /// Modules enabled on this instance (see `modules.rs`). Default: all of them.
    pub modules: Vec<crate::modules::Module>,
    /// Hosts that may reach the admin module and the web GUI's admin pages. Empty =
    /// the same hosts as the vault (`VAULT_HOSTS`), and when that is empty too, every
    /// allowed host.
    pub admin_hosts: Vec<String>,
    /// OpenID Connect login for the web GUI (`OIDC_ISSUER` switches it on).
    pub oidc: Option<crate::oidc::OidcSettings>,
    /// Key that signs session cookies (`SESSION_SECRET`); random per start when unset.
    pub session_secret: Option<String>,
    /// Failed authentications per client address before it is blocked for the window.
    pub auth_fail_limit: usize,
    pub auth_fail_window_secs: u64,
    /// File bundles the `dist` module serves (`name=owner/repo[:path]`).
    pub dist_bundles: Vec<crate::dist::Bundle>,
    /// Largest single file, and largest bundle, the `dist` module serves.
    pub dist_max_file_bytes: u64,
    pub dist_max_bundle_bytes: u64,
    /// Serve the web GUI at `/ui`.
    pub ui_enabled: bool,
    /// Hosts that may reach the vault (REST `/v1/vault/*` and the `vault_*` MCP
    /// tools). Empty = every allowed host (default). Set it to a private-network-only
    /// hostname to keep secrets off the public kb route.
    pub vault_hosts: Vec<String>,
    pub port: u16,
    // --- Cleanup (deterministic staleness report) ---
    pub cleanup_stale_days: u64,
    pub cleanup_archive_days: u64,
    // --- Vaultwarden mirror (one way: vault -> Vaultwarden) ---
    /// Master switch. Off => no background runs, mirror tool answers "not configured".
    pub mirror_enabled: bool,
    pub vaultwarden_url: String,
    /// Account email of the dedicated mirror user (must be able to manage the org
    /// collections; 2FA must be OFF - password-grant login).
    pub vaultwarden_account: String,
    /// Master password of the mirror account (secret; env only, never logged).
    pub vaultwarden_password: Option<String>,
    pub vaultwarden_client_id: String,
    /// Org name to mirror into (resolved via /api/sync unless org_id is set).
    pub vaultwarden_org: String,
    /// Org id override (skips name resolution).
    pub vaultwarden_org_id: Option<String>,
    /// Collection name prefix: one collection per namespace "<prefix>/<namespace>".
    pub mirror_prefix: String,
    pub mirror_interval_hours: u64,
    /// Env-level dry run (the MCP tool can also dry-run per call).
    pub mirror_dry_run: bool,
    // --- kb git mirror (off-host copy of the kb repos) ---
    pub kb_mirror_enabled: bool,
    /// Base URL of the external git host; per repo: <remote>/<repo>.git.
    /// The remote must be a DEDICATED mirror (push --mirror overwrites all refs).
    pub kb_mirror_remote: Option<String>,
    /// Credential for the external remote (unset = anonymous).
    pub kb_mirror_token: Option<String>,
    /// Bare mirror clones live here (default inside /data, so your volume backup covers it).
    pub kb_mirror_dir: String,
    pub kb_mirror_interval_hours: u64,
    pub kb_mirror_dry_run: bool,
    // --- Index identity ---
    /// Bump when chunking, prompts or the embedding model change: forces a full re-index.
    pub schema_version: &'static str,
    pub index: &'static str,
    pub prefix: &'static str,
    #[allow(dead_code)] // parity with the sidecar config; store uses the meta:doc: constants
    pub meta_prefix: &'static str,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let cfg = Config {
            gitea_url: env_str("GITEA_URL", "http://localhost:3000")
                .trim_end_matches('/')
                .to_string(),
            gitea_token: env_str("GITEA_TOKEN", ""),
            git_repos: env_list("GIT_REPOS", ""),
            git_ref: env_str("GIT_REF", "main"),
            git_prefix: env_str("GIT_PREFIX", "kb"),
            write_gitea_token: {
                let v = env_str("WRITE_GITEA_TOKEN", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            },
            write_repos: {
                let mut repos = env_list("WRITE_REPOS", "");
                let single = env_str("WRITE_REPO", "");
                if !single.is_empty() {
                    repos.push(single);
                }
                let mut out: Vec<String> = Vec::new();
                for r in repos {
                    let r = r.trim_end_matches('/').to_string();
                    if !out.contains(&r) {
                        out.push(r);
                    }
                }
                out
            },
            embed_url: env_str("EMBED_URL", "http://llama-embed:8080/v1/embeddings"),
            embed_api_key: {
                let v = env_str("EMBED_API_KEY", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            },
            embed_model: env_str("EMBED_MODEL", "embeddinggemma-300M-Q8_0"),
            embed_dim: env_usize("EMBED_DIM", 768),
            embed_batch: env_usize("EMBED_BATCH", 4),
            redis_url: env_str("REDIS_URL", "redis://redis:6379/0"),
            poll_seconds: env_u64("POLL_SECONDS", 60),
            text_weight: env_f32("TEXT_WEIGHT", 0.1),
            max_chunk_chars: env_usize("MAX_CHUNK_CHARS", 1800),
            mcp_path: env_str("MCP_PATH", "/mcp"),
            users_file: env_str("USERS_FILE", "/run/users.json"),
            vault_db: env_str("VAULT_DB", "/data/vault.sqlite3"),
            allowed_hosts: env_list("ALLOWED_HOSTS", "localhost,127.0.0.1"),
            vault_hosts: env_list("VAULT_HOSTS", ""),
            admin_hosts: env_list("ADMIN_HOSTS", ""),
            ui_enabled: env_bool("UI_ENABLED", true),
            oidc: oidc_from_env()?,
            session_secret: {
                let v = env_str("SESSION_SECRET", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            },
            auth_fail_limit: env_usize("AUTH_FAIL_LIMIT", 20),
            auth_fail_window_secs: env_u64("AUTH_FAIL_WINDOW_SECONDS", 300),
            dist_bundles: crate::dist::parse_bundles(&env_list("DIST_BUNDLES", ""))
                .map_err(|e| anyhow::anyhow!("DIST_BUNDLES: {e}"))?,
            dist_max_file_bytes: env_u64("DIST_MAX_FILE_BYTES", 2 * 1024 * 1024),
            dist_max_bundle_bytes: env_u64("DIST_MAX_BUNDLE_BYTES", 20 * 1024 * 1024),
            modules: {
                let names = env_list("MODULES", "");
                if names.is_empty() {
                    crate::modules::Module::all()
                } else {
                    crate::modules::parse_list(&names)
                        .map_err(|e| anyhow::anyhow!("MODULES: {e}"))?
                }
            },
            port: env_u64("PORT", 8000) as u16,
            cleanup_stale_days: env_u64("CLEANUP_STALE_DAYS", 90),
            cleanup_archive_days: env_u64("CLEANUP_ARCHIVE_DAYS", 180),
            mirror_enabled: env_bool("VAULTWARDEN_MIRROR_ENABLED", false),
            vaultwarden_url: env_str("VAULTWARDEN_URL", "http://localhost:8080")
                .trim_end_matches('/')
                .to_string(),
            vaultwarden_account: env_str("VAULTWARDEN_ACCOUNT", ""),
            vaultwarden_password: {
                let v = env_str("VAULTWARDEN_PASSWORD", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            },
            vaultwarden_client_id: env_str("VAULTWARDEN_CLIENT_ID", "rustymind"),
            vaultwarden_org: env_str("VAULTWARDEN_ORG", "rustyMind"),
            vaultwarden_org_id: {
                let v = env_str("VAULTWARDEN_ORG_ID", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            },
            mirror_prefix: env_str("VAULTWARDEN_MIRROR_PREFIX", "RustyMind"),
            mirror_interval_hours: env_u64("VAULTWARDEN_MIRROR_INTERVAL_HOURS", 24),
            mirror_dry_run: env_bool("VAULTWARDEN_MIRROR_DRY_RUN", false),
            kb_mirror_enabled: env_bool("KB_MIRROR_ENABLED", false),
            kb_mirror_remote: {
                let v = env_str("KB_MIRROR_REMOTE", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            },
            kb_mirror_token: {
                let v = env_str("KB_MIRROR_TOKEN", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            },
            kb_mirror_dir: env_str("KB_MIRROR_DIR", "/data/kb-mirrors"),
            kb_mirror_interval_hours: env_u64("KB_MIRROR_INTERVAL_HOURS", 24),
            kb_mirror_dry_run: env_bool("KB_MIRROR_DRY_RUN", false),
            schema_version: "rm1",
            index: "idx:kb",
            prefix: "kb:",
            meta_prefix: "meta:",
        };
        if cfg.gitea_token.is_empty() {
            anyhow::bail!("GITEA_TOKEN is required (read-only token on the kb repos)");
        }
        if cfg.git_repos.is_empty() {
            anyhow::bail!("GIT_REPOS is required (comma separated Gitea repos)");
        }
        if cfg.mirror_enabled
            && (cfg.vaultwarden_account.is_empty() || cfg.vaultwarden_password.is_none())
        {
            anyhow::bail!(
                "VAULTWARDEN_MIRROR_ENABLED=true requires VAULTWARDEN_ACCOUNT and VAULTWARDEN_PASSWORD"
            );
        }
        if cfg.kb_mirror_enabled && cfg.kb_mirror_remote.is_none() {
            anyhow::bail!("KB_MIRROR_ENABLED=true requires KB_MIRROR_REMOTE");
        }
        Ok(cfg)
    }

    /// Schema identity: any change here (version, model, dims, chunk size) forces a full re-index.
    pub fn schema_id(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.schema_version, self.embed_model, self.embed_dim, self.max_chunk_chars
        )
    }

    pub fn writes_enabled(&self) -> bool {
        self.write_gitea_token.is_some() && !self.write_repos.is_empty()
    }

    pub fn module_enabled(&self, m: crate::modules::Module) -> bool {
        self.modules.contains(&m)
    }

    /// The host allow-list that applies to a module (empty = no extra restriction).
    pub fn hosts_for(&self, m: crate::modules::Module) -> &[String] {
        use crate::modules::Module;
        match m {
            Module::Vault | Module::Mirror => &self.vault_hosts,
            Module::Admin => {
                if self.admin_hosts.is_empty() {
                    &self.vault_hosts
                } else {
                    &self.admin_hosts
                }
            }
            Module::KbRead | Module::KbWrite | Module::Dist => &[],
        }
    }

    /// The effective configuration as (variable, value, secret, set), secrets masked.
    /// A secret is reported only as set or unset, never by value or length. A unit test
    /// keeps this list in step with every variable the code reads.
    pub fn describe(&self) -> Vec<(&'static str, String, bool, bool)> {
        let plain = |n: &'static str, v: String| (n, v.clone(), false, !v.is_empty());
        let secret = |n: &'static str, set: bool| {
            (
                n,
                if set {
                    "(set)".to_string()
                } else {
                    "(unset)".to_string()
                },
                true,
                set,
            )
        };
        let list = |v: &Vec<String>| v.join(",");
        vec![
            plain("GITEA_URL", self.gitea_url.clone()),
            secret("GITEA_TOKEN", !self.gitea_token.is_empty()),
            plain("GIT_REPOS", list(&self.git_repos)),
            plain("GIT_REF", self.git_ref.clone()),
            plain("GIT_PREFIX", self.git_prefix.clone()),
            secret("WRITE_GITEA_TOKEN", self.write_gitea_token.is_some()),
            plain("WRITE_REPOS", list(&self.write_repos)),
            plain("WRITE_REPO", "(alias of WRITE_REPOS)".to_string()),
            plain("EMBED_URL", self.embed_url.clone()),
            secret("EMBED_API_KEY", self.embed_api_key.is_some()),
            plain("EMBED_MODEL", self.embed_model.clone()),
            plain("EMBED_DIM", self.embed_dim.to_string()),
            plain("EMBED_BATCH", self.embed_batch.to_string()),
            plain("REDIS_URL", self.redis_url.clone()),
            plain("POLL_SECONDS", self.poll_seconds.to_string()),
            plain("TEXT_WEIGHT", self.text_weight.to_string()),
            plain("MAX_CHUNK_CHARS", self.max_chunk_chars.to_string()),
            plain("MCP_PATH", self.mcp_path.clone()),
            plain("USERS_FILE", self.users_file.clone()),
            plain("VAULT_DB", self.vault_db.clone()),
            plain("ALLOWED_HOSTS", list(&self.allowed_hosts)),
            plain(
                "MODULES",
                self.modules
                    .iter()
                    .map(|m| m.name())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            plain("ADMIN_HOSTS", list(&self.admin_hosts)),
            plain("UI_ENABLED", self.ui_enabled.to_string()),
            plain(
                "OIDC_ISSUER",
                self.oidc
                    .as_ref()
                    .map(|o| o.issuer.clone())
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_CLIENT_ID",
                self.oidc
                    .as_ref()
                    .map(|o| o.client_id.clone())
                    .unwrap_or_default(),
            ),
            secret(
                "OIDC_CLIENT_SECRET",
                self.oidc
                    .as_ref()
                    .is_some_and(|o| o.client_secret.is_some()),
            ),
            plain(
                "OIDC_REDIRECT_URL",
                self.oidc
                    .as_ref()
                    .map(|o| o.redirect_url.clone())
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_SCOPES",
                self.oidc
                    .as_ref()
                    .map(|o| o.scopes.join(","))
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_REQUIRE_AMR",
                self.oidc
                    .as_ref()
                    .map(|o| o.require_amr.join(","))
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_REQUIRE_ACR",
                self.oidc
                    .as_ref()
                    .map(|o| o.require_acr.join(","))
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_SESSION_SECONDS",
                self.oidc
                    .as_ref()
                    .map(|o| o.session_secs.to_string())
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_IDLE_SECONDS",
                self.oidc
                    .as_ref()
                    .map(|o| o.idle_secs.to_string())
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_STEPUP_SECONDS",
                self.oidc
                    .as_ref()
                    .map(|o| o.stepup_secs.to_string())
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_ALLOW_INSECURE_ISSUER",
                self.oidc
                    .as_ref()
                    .map(|o| o.allow_insecure_issuer.to_string())
                    .unwrap_or_default(),
            ),
            plain(
                "OIDC_FORCE_LOGIN",
                self.oidc
                    .as_ref()
                    .map(|o| o.force_login.to_string())
                    .unwrap_or_default(),
            ),
            secret("SESSION_SECRET", self.session_secret.is_some()),
            plain("AUTH_FAIL_LIMIT", self.auth_fail_limit.to_string()),
            plain(
                "AUTH_FAIL_WINDOW_SECONDS",
                self.auth_fail_window_secs.to_string(),
            ),
            plain(
                "DIST_BUNDLES",
                self.dist_bundles
                    .iter()
                    .map(|b| {
                        if b.path.is_empty() {
                            format!("{}={}", b.name, b.repo)
                        } else {
                            format!("{}={}:{}", b.name, b.repo, b.path)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            plain("DIST_MAX_FILE_BYTES", self.dist_max_file_bytes.to_string()),
            plain(
                "DIST_MAX_BUNDLE_BYTES",
                self.dist_max_bundle_bytes.to_string(),
            ),
            plain("VAULT_HOSTS", list(&self.vault_hosts)),
            plain("PORT", self.port.to_string()),
            plain("CLEANUP_STALE_DAYS", self.cleanup_stale_days.to_string()),
            plain(
                "CLEANUP_ARCHIVE_DAYS",
                self.cleanup_archive_days.to_string(),
            ),
            plain(
                "VAULTWARDEN_MIRROR_ENABLED",
                self.mirror_enabled.to_string(),
            ),
            plain("VAULTWARDEN_URL", self.vaultwarden_url.clone()),
            plain("VAULTWARDEN_ACCOUNT", self.vaultwarden_account.clone()),
            secret("VAULTWARDEN_PASSWORD", self.vaultwarden_password.is_some()),
            plain("VAULTWARDEN_CLIENT_ID", self.vaultwarden_client_id.clone()),
            plain("VAULTWARDEN_ORG", self.vaultwarden_org.clone()),
            plain(
                "VAULTWARDEN_ORG_ID",
                self.vaultwarden_org_id.clone().unwrap_or_default(),
            ),
            plain("VAULTWARDEN_MIRROR_PREFIX", self.mirror_prefix.clone()),
            plain(
                "VAULTWARDEN_MIRROR_INTERVAL_HOURS",
                self.mirror_interval_hours.to_string(),
            ),
            plain(
                "VAULTWARDEN_MIRROR_DRY_RUN",
                self.mirror_dry_run.to_string(),
            ),
            plain("KB_MIRROR_ENABLED", self.kb_mirror_enabled.to_string()),
            plain(
                "KB_MIRROR_REMOTE",
                self.kb_mirror_remote.clone().unwrap_or_default(),
            ),
            secret("KB_MIRROR_TOKEN", self.kb_mirror_token.is_some()),
            plain("KB_MIRROR_DIR", self.kb_mirror_dir.clone()),
            plain(
                "KB_MIRROR_INTERVAL_HOURS",
                self.kb_mirror_interval_hours.to_string(),
            ),
            plain("KB_MIRROR_DRY_RUN", self.kb_mirror_dry_run.to_string()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_list_splits_and_trims() {
        unsafe { env::set_var("RM_TEST_LIST", " a , b ,,c ") };
        assert_eq!(env_list("RM_TEST_LIST", ""), vec!["a", "b", "c"]);
    }

    #[test]
    fn describe_lists_every_variable_and_never_a_secret() {
        let src = include_str!("config.rs");
        let read: std::collections::BTreeSet<String> = src
            .split("env_")
            .skip(1)
            .filter_map(|chunk| {
                let (_, rest) = chunk.split_once('(')?;
                let rest = rest.trim_start();
                let name = rest.strip_prefix('"')?.split('"').next()?;
                (name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    && !name.starts_with("RM_TEST_"))
                .then(|| name.to_string())
            })
            .collect();
        let cfg = Config {
            gitea_token: "super-secret-token-value".into(),
            write_gitea_token: Some("write-secret-value".into()),
            embed_api_key: Some("embed-secret-value".into()),
            vaultwarden_password: Some("vw-secret-value".into()),
            kb_mirror_token: Some("mirror-secret-value".into()),
            ..Default::default()
        };
        let described = cfg.describe();
        let names: std::collections::BTreeSet<String> =
            described.iter().map(|d| d.0.to_string()).collect();
        let missing: Vec<_> = read.difference(&names).collect();
        assert!(
            missing.is_empty(),
            "variables read but not described: {missing:?}"
        );
        let flat: String = described
            .iter()
            .map(|d| format!("{}={}\n", d.0, d.1))
            .collect();
        assert!(
            !flat.contains("secret-value"),
            "a secret value leaked into describe()"
        );
    }

    #[test]
    fn hosts_for_falls_back_from_admin_to_vault() {
        use crate::modules::Module;
        let mut c = Config {
            vault_hosts: vec!["v.example.com".into()],
            ..Default::default()
        };
        assert_eq!(c.hosts_for(Module::Admin), ["v.example.com".to_string()]);
        c.admin_hosts = vec!["a.example.com".into()];
        assert_eq!(c.hosts_for(Module::Admin), ["a.example.com".to_string()]);
        assert_eq!(c.hosts_for(Module::Vault), ["v.example.com".to_string()]);
        assert!(c.hosts_for(Module::KbRead).is_empty());
    }

    #[test]
    fn host_matching_rules() {
        let allowed = vec!["kb.example.com".to_string(), "127.0.0.1:9123".to_string()];
        assert!(host_matches("kb.example.com", &allowed));
        assert!(
            host_matches("KB.example.com:443", &allowed),
            "port-less entry matches any port"
        );
        assert!(host_matches("127.0.0.1:9123", &allowed));
        assert!(!host_matches("vault.example.com", &allowed));
        assert!(!host_matches("", &allowed));
    }

    #[test]
    fn env_str_falls_back() {
        assert_eq!(env_str("RM_TEST_MISSING_XYZ", "dflt"), "dflt");
    }
}
