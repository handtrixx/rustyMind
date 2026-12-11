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
    pub write_repo: Option<String>,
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
            write_repo: {
                let v = env_str("WRITE_REPO", "");
                if v.is_empty() {
                    None
                } else {
                    Some(v.trim_end_matches('/').to_string())
                }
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
        self.write_gitea_token.is_some() && self.write_repo.is_some()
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
