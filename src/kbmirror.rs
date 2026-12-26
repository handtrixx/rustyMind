//! Optional off-host git mirror of the kb repos (backup redundancy beyond the
//! /data backups; optional, off by default).
//!
//! One way: Gitea -> an external git remote, on an interval (default 24 h) or
//! on demand via the `kb_mirror` MCP tool. Each configured repo gets a bare
//! mirror clone under KB_MIRROR_DIR (default /data/kb-mirrors, i.e. inside the
//! existing /data volume, covered by your volume backup), refreshed with
//! `git fetch --prune` and published with `git push --mirror`.
//!
//! SAFETY RULES:
//! - The external remote must be a DEDICATED mirror repo: `push --mirror`
//!   overwrites every ref there, including deletions.
//! - Credentials never touch URLs, argv or git config: a GIT_ASKPASS helper
//!   (mode 700, written into the mirror dir) reads the token from the child
//!   process environment (RM_ASKPASS_SECRET). Error output is scrubbed of the
//!   secret as defence in depth.
//! - Gitea side authenticates with GITEA_TOKEN (read token is enough for
//!   fetch); the external remote uses KB_MIRROR_TOKEN (unset = anonymous).

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct KbMirrorConfig {
    pub enabled: bool,
    /// Base URL of the external git host, e.g. https://github.com/your-org/kb-mirror
    /// (per repo: <remote>/<repo>.git).
    pub remote: Option<String>,
    /// Credential for the external remote (token; unset = anonymous).
    pub token: Option<String>,
    pub dir: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RepoResult {
    pub repo: String,
    /// cloned | fetched
    pub fetched: String,
    /// pushed | dry-run | skipped
    pub pushed: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub struct KbMirror {
    cfg: KbMirrorConfig,
    gitea_url: String,
    gitea_token: String,
    repos: Vec<String>,
}

impl KbMirror {
    pub fn new(
        cfg: KbMirrorConfig,
        gitea_url: String,
        gitea_token: String,
        repos: Vec<String>,
    ) -> Self {
        KbMirror {
            cfg,
            gitea_url,
            gitea_token,
            repos,
        }
    }

    pub fn configured(&self) -> bool {
        self.cfg.enabled && self.cfg.remote.is_some()
    }

    /// Bare-mirror directory name for a repo ("acme/kb-main" ->
    /// "acme_kb-main.git"); everything outside [A-Za-z0-9._-] becomes "_".
    pub fn dir_name(repo: &str) -> String {
        let safe: String = repo
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("{safe}.git")
    }

    /// External target URL for a repo.
    pub fn target_url(&self, repo: &str) -> Result<String> {
        let base = self
            .cfg
            .remote
            .as_deref()
            .context("kb mirror remote not configured (KB_MIRROR_REMOTE)")?;
        Ok(format!("{}/{repo}.git", base.trim_end_matches('/')))
    }

    /// The askpass helper: mode 700, reads the secret from RM_ASKPASS_SECRET.
    /// Written fresh on every run so a permission drift self-heals.
    fn askpass_path(&self) -> Result<PathBuf> {
        let dir = Path::new(&self.cfg.dir);
        std::fs::create_dir_all(dir).context("create kb mirror dir")?;
        let path = dir.join(".askpass.sh");
        std::fs::write(
            &path,
            "#!/bin/sh\ncase \"$1\" in\n  Username*) echo rustymind ;;\n  Password*) printf %s \"$RM_ASKPASS_SECRET\" ;;\nesac\n",
        )
        .context("write askpass helper")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .context("chmod askpass helper")?;
        }
        Ok(path)
    }

    /// Run git with the askpass credential helper. `secret` None = no helper
    /// (anonymous remote). Output is scrubbed of the secret.
    pub(crate) fn git(
        &self,
        args: &[&str],
        cwd: Option<&Path>,
        secret: Option<&str>,
    ) -> Result<String> {
        let askpass = self.askpass_path()?;
        let mut cmd = Command::new("git");
        cmd.args(args).env("GIT_TERMINAL_PROMPT", "0");
        if let Some(c) = cwd {
            cmd.current_dir(c);
        }
        if let Some(secret) = secret {
            cmd.env("GIT_ASKPASS", &askpass)
                .env("RM_ASKPASS_SECRET", secret);
        }
        let out = cmd.output().with_context(|| {
            format!(
                "git {} (is git installed in the image?)",
                args.first().unwrap_or(&"?")
            )
        })?;
        let mut text = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            let mut err = String::from_utf8_lossy(&out.stderr).to_string();
            if err.trim().is_empty() {
                err = text.clone();
            }
            // Defence in depth: the secret must never surface, even if git echoes it.
            if let Some(s) = secret {
                err = err.replace(s, "***");
            }
            let err: String = err
                .chars()
                .filter(|c| !c.is_control() || *c == '\n')
                .take(600)
                .collect();
            bail!("git {} failed: {}", args.join(" "), err.trim());
        }
        if let Some(s) = secret {
            text = text.replace(s, "***");
        }
        Ok(text)
    }

    /// Mirror every configured repo (or just `only`). Blocking git work runs in
    /// spawn_blocking; this is called from the interval task and the MCP tool.
    pub async fn run(&self, dry_run: bool, only: Option<&str>) -> Result<Vec<RepoResult>> {
        if !self.configured() {
            bail!(
                "kb git mirror not configured (need KB_MIRROR_ENABLED=true plus KB_MIRROR_REMOTE)"
            );
        }
        let repos: Vec<String> = match only {
            Some(r) => {
                anyhow::ensure!(
                    self.repos.iter().any(|x| x == r),
                    "repo {r:?} is not in GIT_REPOS"
                );
                vec![r.to_string()]
            }
            None => self.repos.clone(),
        };
        let dry_run = dry_run || self.cfg.dry_run;
        let mut out = Vec::new();
        for repo in repos {
            let res = tokio::task::spawn_blocking({
                let me = RepoJob {
                    cfg: self.cfg.clone(),
                    gitea_url: self.gitea_url.clone(),
                    gitea_token: self.gitea_token.clone(),
                    repo: repo.clone(),
                    dry_run,
                };
                move || me.execute()
            })
            .await
            .context("spawn_blocking")?;
            out.push(res);
        }
        Ok(out)
    }
}

/// The blocking half, kept free of async so it can run in spawn_blocking.
struct RepoJob {
    cfg: KbMirrorConfig,
    gitea_url: String,
    gitea_token: String,
    repo: String,
    dry_run: bool,
}

impl RepoJob {
    fn execute(&self) -> RepoResult {
        let mut res = RepoResult {
            repo: self.repo.clone(),
            fetched: "skipped".into(),
            pushed: "skipped".into(),
            ok: true,
            error: None,
        };
        // A throwaway KbMirror just for its git()/askpass helpers.
        let helper = KbMirror {
            cfg: self.cfg.clone(),
            gitea_url: self.gitea_url.clone(),
            gitea_token: self.gitea_token.clone(),
            repos: vec![],
        };
        let dir = PathBuf::from(&self.cfg.dir).join(KbMirror::dir_name(&self.repo));
        // repo is "owner/name"; gitea_url carries no trailing slash.
        let source = format!("{}/{}.git", self.gitea_url.trim_end_matches('/'), self.repo);
        let target = match helper.target_url(&self.repo) {
            Ok(t) => t,
            Err(e) => {
                res.ok = false;
                res.error = Some(format!("{e:#}"));
                return res;
            }
        };
        // 1. Refresh the bare mirror from Gitea.
        let step = if !dir.exists() {
            helper
                .git(
                    &[
                        "clone",
                        "--mirror",
                        source.as_str(),
                        dir.to_str().unwrap_or_default(),
                    ],
                    None,
                    Some(&self.gitea_token),
                )
                .map(|_| "cloned")
        } else {
            helper
                .git(
                    &["fetch", "--prune", "origin"],
                    Some(&dir),
                    Some(&self.gitea_token),
                )
                .map(|_| "fetched")
        };
        match step {
            Ok(s) => res.fetched = s.to_string(),
            Err(e) => {
                res.ok = false;
                res.error = Some(format!("{e:#}"));
                return res;
            }
        }
        // 2. Publish to the external remote.
        let mut push_args: Vec<&str> = vec!["push", "--mirror"];
        if self.dry_run {
            push_args.push("--dry-run");
        }
        push_args.push(target.as_str());
        let push_secret = self.cfg.token.as_deref();
        match helper.git(&push_args, Some(&dir), push_secret) {
            Ok(_) => res.pushed = if self.dry_run { "dry-run" } else { "pushed" }.to_string(),
            Err(e) => {
                res.ok = false;
                res.error = Some(format!("{e:#}"));
            }
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_name_sanitizes() {
        assert_eq!(KbMirror::dir_name("acme/kb-main"), "acme_kb-main.git");
        assert_eq!(KbMirror::dir_name("a b/c!d"), "a_b_c_d.git");
        assert_eq!(KbMirror::dir_name("ok-._x9"), "ok-._x9.git");
    }

    #[test]
    fn target_url_joins_base_and_repo() {
        let m = KbMirror::new(
            KbMirrorConfig {
                enabled: true,
                remote: Some("https://github.com/mirror/".into()),
                token: None,
                dir: "/tmp/x".into(),
                dry_run: false,
            },
            "https://git.example.com".into(),
            "t".into(),
            vec![],
        );
        assert_eq!(
            m.target_url("acme/kb-main").unwrap(),
            "https://github.com/mirror/acme/kb-main.git"
        );
    }

    #[test]
    fn askpass_helper_is_private_and_reads_env() {
        let dir = std::env::temp_dir().join(format!("rm-kbmirror-{}", std::process::id()));
        let m = KbMirror::new(
            KbMirrorConfig {
                enabled: true,
                remote: Some("https://example.invalid/x".into()),
                token: None,
                dir: dir.to_str().unwrap().into(),
                dry_run: false,
            },
            "https://git.example.com".into(),
            "t".into(),
            vec![],
        );
        let path = m.askpass_path().unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("RM_ASKPASS_SECRET"));
        assert!(!content.contains("t\n")); // no secret material in the script
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unconfigured_run_fails_clearly() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let m = KbMirror::new(
            KbMirrorConfig {
                enabled: false,
                remote: None,
                token: None,
                dir: "/tmp/x".into(),
                dry_run: false,
            },
            "https://git.example.com".into(),
            "t".into(),
            vec![],
        );
        let err = rt.block_on(m.run(false, None)).unwrap_err();
        assert!(err.to_string().contains("not configured"), "{err}");
    }
}
