//! Optional plaintext Markdown export from the in-memory KB to a Git worktree.
//!
//! This is deliberately separate from the encrypted snapshot store. The export is opt-in,
//! uses Obsidian-compatible Markdown, and never changes the encrypted on-disk snapshot.

use crate::kbmirror::{KbMirror, KbMirrorConfig, RepoResult};
use crate::memory_kb::{ExportFile, MemoryKb};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub struct GitExport {
    cfg: KbMirrorConfig,
}

impl GitExport {
    pub fn new(cfg: KbMirrorConfig) -> Self {
        GitExport { cfg }
    }

    pub async fn run(
        &self,
        kb: &MemoryKb,
        only: Option<&str>,
        dry_run: bool,
    ) -> Result<Vec<RepoResult>> {
        if !self.cfg.enabled {
            anyhow::bail!("kb git export not configured (KB_MIRROR_ENABLED=true required)");
        }
        let collections = match only {
            Some(collection) => {
                anyhow::ensure!(
                    kb.collections().iter().any(|item| item == collection),
                    "collection {collection:?} is not configured"
                );
                vec![collection.to_string()]
            }
            None => kb.collections(),
        };
        let dry_run = dry_run || self.cfg.dry_run;
        let mut results = Vec::new();
        for collection in collections {
            let files = kb.export_markdown(Some(&collection)).await;
            let cfg = self.cfg.clone();
            let result =
                tokio::task::spawn_blocking(move || execute(cfg, collection, files, dry_run))
                    .await
                    .context("Git export task")?;
            results.push(result);
        }
        Ok(results)
    }
}

fn execute(
    cfg: KbMirrorConfig,
    collection: String,
    files: Vec<ExportFile>,
    dry_run: bool,
) -> RepoResult {
    let mut result = RepoResult {
        repo: collection.clone(),
        fetched: "exported".into(),
        pushed: "skipped".into(),
        ok: true,
        error: None,
    };
    let step = (|| -> Result<String> {
        if files.is_empty() {
            return Ok("unchanged".into());
        }
        let helper = KbMirror::new(cfg.clone(), String::new(), String::new(), vec![]);
        let worktree = PathBuf::from(&cfg.dir).join(KbMirror::dir_name(&collection));
        if worktree.exists() && is_symlink(&worktree)? {
            anyhow::bail!("export worktree must not be a symlink");
        }
        if !worktree.exists() {
            std::fs::create_dir_all(&worktree).context("create export worktree")?;
        }
        if !worktree.join(".git").exists() {
            if let Some(remote) = cfg.remote.as_deref() {
                helper.git(
                    &[
                        "clone",
                        remote,
                        worktree.to_str().context("invalid worktree path")?,
                    ],
                    None,
                    cfg.token.as_deref(),
                )?;
            } else {
                helper.git(
                    &["init", worktree.to_str().context("invalid worktree path")?],
                    None,
                    None,
                )?;
            }
        }
        let before = helper.git(&["status", "--porcelain"], Some(&worktree), None)?;
        if !before.trim().is_empty() {
            anyhow::bail!("export worktree has uncommitted changes");
        }
        let mut relatives = Vec::new();
        for file in files {
            let relative = export_relative(&file)?;
            ensure_no_symlink(&worktree, &relative)?;
            let destination = worktree.join(&relative);
            if let Some(parent) = destination.parent() {
                std::fs::create_dir_all(parent).context("create export directory")?;
            }
            write_atomic_text(&destination, &file.markdown)?;
            relatives.push(relative);
        }
        let mut add_args = vec!["add".to_string(), "--".to_string()];
        add_args.extend(
            relatives
                .iter()
                .map(|path| path.to_string_lossy().to_string()),
        );
        let add_refs: Vec<&str> = add_args.iter().map(String::as_str).collect();
        helper.git(&add_refs, Some(&worktree), None)?;
        let status = helper.git(&["status", "--porcelain"], Some(&worktree), None)?;
        if status.trim().is_empty() {
            return Ok("unchanged".into());
        }
        helper.git(
            &[
                "-c",
                "user.name=rustymind",
                "-c",
                "user.email=rustymind@example.com",
                "commit",
                "-m",
                "chore: export KB markdown",
            ],
            Some(&worktree),
            None,
        )?;
        if cfg.remote.is_some() {
            if dry_run {
                helper.git(
                    &["push", "--dry-run", "origin", "HEAD"],
                    Some(&worktree),
                    cfg.token.as_deref(),
                )?;
                Ok("dry-run".into())
            } else {
                helper.git(
                    &["push", "origin", "HEAD"],
                    Some(&worktree),
                    cfg.token.as_deref(),
                )?;
                Ok("pushed".into())
            }
        } else {
            Ok("local".into())
        }
    })();
    match step {
        Ok(status) => result.pushed = status,
        Err(error) => {
            result.ok = false;
            result.error = Some(format!("{error:#}"));
        }
    }
    result
}

fn export_relative(file: &ExportFile) -> Result<PathBuf> {
    MemoryKb::validate_location(&file.collection, &file.path)?;
    let relative = PathBuf::from(&file.collection).join(&file.path);
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        anyhow::bail!("unsafe export path");
    }
    Ok(relative)
}

fn is_symlink(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.file_type().is_symlink()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("inspect export path"),
    }
}

fn ensure_no_symlink(root: &Path, relative: &Path) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        if is_symlink(&current)? {
            anyhow::bail!("export path traverses a symlink");
        }
    }
    Ok(())
}

fn write_atomic_text(path: &Path, content: &str) -> Result<()> {
    let parent = path.parent().context("export file has no parent")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid export file name")?;
    let temporary = parent.join(format!(".{name}.tmp-{}", rand::random::<u64>()));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options
            .open(&temporary)
            .context("create export temporary file")?;
        std::io::Write::write_all(&mut file, content.as_bytes()).context("write export")?;
        file.sync_all().context("sync export")?;
        std::fs::rename(&temporary, path).context("replace export")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn config() -> Config {
        let mut cfg = Config::with_live(|live| live.write_repos = vec!["acme/kb".into()]);
        cfg.git_repos = vec!["acme/kb".into()];
        cfg.git_prefix = "kb".into();
        cfg
    }

    #[tokio::test]
    async fn exports_readable_markdown_to_a_local_git_worktree() {
        let dir = std::env::temp_dir().join(format!("rm-git-export-{}", rand::random::<u64>()));
        let kb = MemoryKb::open(config(), dir.join("kb.snapshot"), "test-key")
            .await
            .unwrap();
        kb.kb_new(
            "alice",
            "acme/kb",
            "hello",
            "Hello",
            "ordinary body",
            "medium",
            "",
            "",
            "agent-run",
        )
        .await
        .unwrap();
        let cfg = KbMirrorConfig {
            enabled: true,
            remote: None,
            token: None,
            dir: dir.join("export").to_string_lossy().to_string(),
            dry_run: false,
        };
        let results = GitExport::new(cfg)
            .run(&kb, Some("acme/kb"), false)
            .await
            .unwrap();
        assert!(results[0].ok, "{:?}", results[0].error);
        assert_eq!(results[0].pushed, "local");
        let worktree = dir.join("export").join(KbMirror::dir_name("acme/kb"));
        let exported = worktree.join("acme/kb/kb/hello.md");
        let markdown = std::fs::read_to_string(exported).unwrap();
        assert!(markdown.starts_with("---\ntitle:"));
        assert!(markdown.contains("ordinary body"));
        let log = std::process::Command::new("git")
            .args(["log", "-1", "--pretty=%s"])
            .current_dir(worktree)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&log.stdout).contains("export KB markdown"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn pushes_markdown_to_a_real_bare_remote() {
        let dir = std::env::temp_dir().join(format!("rm-git-remote-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let remote = dir.join("remote.git");
        let init = std::process::Command::new("git")
            .args(["init", "--bare", remote.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "{}",
            String::from_utf8_lossy(&init.stderr)
        );
        let kb = MemoryKb::open(config(), dir.join("kb.snapshot"), "test-key")
            .await
            .unwrap();
        kb.kb_new(
            "alice",
            "acme/kb",
            "hello",
            "Hello",
            "ordinary body",
            "medium",
            "",
            "",
            "agent-run",
        )
        .await
        .unwrap();
        let cfg = KbMirrorConfig {
            enabled: true,
            remote: Some(remote.to_string_lossy().to_string()),
            token: None,
            dir: dir.join("export").to_string_lossy().to_string(),
            dry_run: false,
        };
        let results = GitExport::new(cfg)
            .run(&kb, Some("acme/kb"), false)
            .await
            .unwrap();
        assert!(results[0].ok, "{:?}", results[0].error);
        assert_eq!(results[0].pushed, "pushed");
        let show = std::process::Command::new("git")
            .args([
                "--git-dir",
                remote.to_str().unwrap(),
                "show",
                "HEAD:acme/kb/kb/hello.md",
            ])
            .output()
            .unwrap();
        assert!(
            show.status.success(),
            "{}",
            String::from_utf8_lossy(&show.stderr)
        );
        let markdown = String::from_utf8_lossy(&show.stdout);
        assert!(markdown.starts_with("---\ntitle:"));
        assert!(markdown.contains("ordinary body"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
