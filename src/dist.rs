//! The `dist` module: serve git-backed file bundles to the hosts that sync them.
//!
//! A bundle is a path inside a git repository (a skill directory, a rules file, a set of
//! configuration templates). Git stays the store and the source of truth; rustyMind only
//! reads the repository's archive and hands out a manifest (path, size, sha256, file mode)
//! and the file contents. The client (`rmctl sync`) verifies every hash before it writes.
//!
//! What is deliberately NOT served: symbolic links and special files (they are listed as
//! skipped), files above `DIST_MAX_FILE_BYTES` (listed as skipped, never truncated), and
//! bundles above `DIST_MAX_BUNDLE_BYTES` (an error, so a host never syncs half a bundle).
//! Binaries and large files belong to other tools; this module is for small bundles.
//!
//! The pure parts (spec parsing, archive to snapshot) are free functions with unit tests;
//! the three tools at the bottom only add the access rules.

use crate::mcp::{error_json, principal_of, RustyMind};
use axum::http::request::Parts;
use base64::Engine;
use flate2::read::GzDecoder;
use rmcp::handler::server::tool::Extension as McpExtension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Read;

/// A configured bundle: `name=owner/repo:subpath`. An empty subpath is the whole repository.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bundle {
    pub name: String,
    pub repo: String,
    pub path: String,
}

fn valid_bundle_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Safe relative path: no empty, `.` or `..` component, no backslash, no NUL, not absolute.
fn safe_rel_path(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.contains('\0')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Parse `DIST_BUNDLES` entries. Unknown shapes fail loudly at startup, like `MODULES`.
pub fn parse_bundles(specs: &[String]) -> Result<Vec<Bundle>, String> {
    let mut out: Vec<Bundle> = Vec::new();
    for s in specs {
        let (name, rest) = s
            .split_once('=')
            .ok_or_else(|| format!("{s:?}: expected name=owner/repo[:path]"))?;
        let name = name.trim();
        if !valid_bundle_name(name) {
            return Err(format!(
                "{s:?}: bundle name must be 1-64 characters of a-z, 0-9, '.', '_' or '-'"
            ));
        }
        let (repo, path) = match rest.split_once(':') {
            Some((r, p)) => (r.trim(), p.trim().trim_matches('/')),
            None => (rest.trim(), ""),
        };
        if repo.split('/').count() != 2 || repo.split('/').any(|c| c.is_empty()) {
            return Err(format!("{s:?}: repository must be owner/repo"));
        }
        if !path.is_empty() && !safe_rel_path(path) {
            return Err(format!("{s:?}: unsafe path {path:?}"));
        }
        if out.iter().any(|b| b.name == name) {
            return Err(format!("duplicate bundle name {name:?}"));
        }
        out.push(Bundle {
            name: name.to_string(),
            repo: repo.to_string(),
            path: path.to_string(),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct DistFile {
    /// Relative to the bundle root, `/`-separated.
    pub path: String,
    /// `0755` when any execute bit is set in git, else `0644`. Nothing else is ever served.
    pub mode: &'static str,
    pub size: u64,
    pub sha256: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub files: Vec<DistFile>,
    pub skipped: Vec<Skipped>,
    /// Short hash of the manifest (paths, modes, hashes): equal revisions mean equal bundles.
    pub revision: String,
}

impl Snapshot {
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// Build the snapshot of one bundle from a repository archive (Gitea's `.tar.gz`, whose
/// entries are prefixed with `<repo>-<ref>/`).
pub fn snapshot_from_archive(
    raw: &[u8],
    subpath: &str,
    max_file: u64,
    max_bundle: u64,
) -> Result<Snapshot, String> {
    let subpath = subpath.trim_matches('/');
    let mut snap = Snapshot::default();
    let mut archive = tar::Archive::new(GzDecoder::new(raw));
    let entries = archive.entries().map_err(|e| format!("archive: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("archive entry: {e}"))?;
        let full = entry
            .path()
            .map_err(|e| format!("archive path: {e}"))?
            .to_string_lossy()
            .to_string();
        let Some((_, repo_rel)) = full.split_once('/') else {
            continue;
        };
        let repo_rel = repo_rel.trim_end_matches('/');
        if repo_rel.is_empty() {
            continue;
        }
        let rel = if subpath.is_empty() {
            repo_rel.to_string()
        } else if repo_rel == subpath {
            // The bundle is a single file: serve it under its own name.
            repo_rel.rsplit('/').next().unwrap_or(repo_rel).to_string()
        } else if let Some(r) = repo_rel.strip_prefix(&format!("{subpath}/")) {
            r.to_string()
        } else {
            continue;
        };
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if !safe_rel_path(&rel) {
            snap.skipped.push(Skipped {
                path: rel,
                reason: "unsafe path".into(),
            });
            continue;
        }
        if !kind.is_file() {
            snap.skipped.push(Skipped {
                path: rel,
                reason: if kind.is_symlink() || kind.is_hard_link() {
                    "symbolic or hard link".into()
                } else {
                    "not a regular file".into()
                },
            });
            continue;
        }
        let size = entry.header().size().unwrap_or(0);
        if size > max_file {
            snap.skipped.push(Skipped {
                path: rel,
                reason: format!("{size} bytes is above DIST_MAX_FILE_BYTES ({max_file})"),
            });
            continue;
        }
        let mode = if entry.header().mode().unwrap_or(0) & 0o111 != 0 {
            "0755"
        } else {
            "0644"
        };
        let mut data = Vec::with_capacity(size as usize);
        entry
            .read_to_end(&mut data)
            .map_err(|e| format!("read {rel}: {e}"))?;
        snap.files.push(DistFile {
            path: rel,
            mode,
            size: data.len() as u64,
            sha256: hex::encode(Sha256::digest(&data)),
            data,
        });
        if snap.bytes() > max_bundle {
            return Err(format!(
                "bundle is larger than DIST_MAX_BUNDLE_BYTES ({max_bundle}); split it into smaller bundles"
            ));
        }
    }
    snap.files.sort_by(|a, b| a.path.cmp(&b.path));
    snap.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    let mut h = Sha256::new();
    for f in &snap.files {
        h.update(format!("{}\0{}\0{}\n", f.path, f.mode, f.sha256));
    }
    snap.revision = hex::encode(h.finalize())[..16].to_string();
    Ok(snap)
}

fn manifest_json(b: &Bundle, snap: &Snapshot) -> serde_json::Value {
    json!({
        "bundle": b.name,
        "revision": snap.revision,
        "files": snap.files.iter().map(|f| json!({
            "path": f.path, "size": f.size, "sha256": f.sha256, "mode": f.mode,
        })).collect::<Vec<_>>(),
        "skipped": snap.skipped.iter().map(|s| json!({
            "path": s.path, "reason": s.reason,
        })).collect::<Vec<_>>(),
    })
}

// --- tools ------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct DistManifestParams {
    /// Bundle name, as listed by dist_list.
    pub bundle: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct DistGetParams {
    /// Bundle name, as listed by dist_list.
    pub bundle: String,
    /// File path relative to the bundle root, exactly as the manifest lists it.
    pub path: String,
}

impl RustyMind {
    /// The bundle `name`, if it exists and the principal may use it.
    fn bundle_for(
        &self,
        principal: &crate::identity::Principal,
        name: &str,
    ) -> Result<Bundle, String> {
        let live = self.cfg.live_settings();
        let b = live
            .dist_bundles
            .iter()
            .find(|b| b.name == name)
            .ok_or_else(|| format!("unknown bundle {name:?}"))?;
        if !principal.may_use_bundle(&b.name) {
            return Err(format!("no access to bundle {name}"));
        }
        Ok(b.clone())
    }

    async fn snapshot_of(&self, b: &Bundle) -> Result<Snapshot, String> {
        let raw = self
            .git_adapter
            .tarball(&b.repo)
            .await
            .map_err(|e| format!("{}: {e:#}", b.repo))?
            .ok_or_else(|| format!("{}: the repository has no commits yet", b.repo))?;
        let live = self.cfg.live_settings();
        let (path, max_file, max_bundle) = (
            b.path.clone(),
            live.dist_max_file_bytes,
            live.dist_max_bundle_bytes,
        );
        tokio::task::spawn_blocking(move || {
            snapshot_from_archive(&raw, &path, max_file, max_bundle)
        })
        .await
        .map_err(|e| format!("snapshot task: {e}"))?
    }
}

#[tool_router(router = dist_tool_router, vis = "pub(crate)")]
impl RustyMind {
    #[tool(
        description = "List the file bundles you may sync (skills, rules, configuration templates) with file count, size and revision. A bundle is a path in a git repository, served read-only with hashes and file modes."
    )]
    pub(crate) async fn dist_list(&self, McpExtension(parts): McpExtension<Parts>) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let mut out = Vec::new();
        let live = self.cfg.live_settings();
        for b in &live.dist_bundles {
            if !principal.may_use_bundle(&b.name) {
                continue;
            }
            match self.snapshot_of(b).await {
                Ok(s) => out.push(json!({
                    "name": b.name, "repo": b.repo, "path": b.path,
                    "files": s.files.len(), "bytes": s.bytes(),
                    "skipped": s.skipped.len(), "revision": s.revision,
                })),
                Err(e) => {
                    out.push(json!({"name": b.name, "repo": b.repo, "path": b.path, "error": e}))
                }
            }
        }
        json!({"bundles": out}).to_string()
    }

    #[tool(
        description = "The manifest of one bundle: every file with its size, sha256 and mode (0644 or 0755), the bundle revision, and the files that were skipped (links, files above the size cap)."
    )]
    pub(crate) async fn dist_manifest(
        &self,
        Parameters(p): Parameters<DistManifestParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let b = match self.bundle_for(&principal, p.bundle.trim()) {
            Ok(b) => b,
            Err(e) => return error_json(&e),
        };
        match self.snapshot_of(&b).await {
            Ok(s) => manifest_json(&b, &s).to_string(),
            Err(e) => error_json(&e),
        }
    }

    #[tool(
        description = "One file of a bundle. Text comes back as utf8, anything else as base64; the sha256 is of the raw bytes, so the client can verify before it writes."
    )]
    pub(crate) async fn dist_get(
        &self,
        Parameters(p): Parameters<DistGetParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let b = match self.bundle_for(&principal, p.bundle.trim()) {
            Ok(b) => b,
            Err(e) => return error_json(&e),
        };
        let snap = match self.snapshot_of(&b).await {
            Ok(s) => s,
            Err(e) => return error_json(&e),
        };
        let Some(f) = snap.files.iter().find(|f| f.path == p.path) else {
            return error_json(&format!("no file {:?} in bundle {}", p.path, b.name));
        };
        let (encoding, content) = match std::str::from_utf8(&f.data) {
            Ok(t) => ("utf8", t.to_string()),
            Err(_) => (
                "base64",
                base64::engine::general_purpose::STANDARD.encode(&f.data),
            ),
        };
        json!({
            "bundle": b.name, "path": f.path, "size": f.size, "sha256": f.sha256,
            "mode": f.mode, "revision": snap.revision, "encoding": encoding, "content": content,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(
        files: &[(&str, &[u8], u32)],
        extra: impl FnOnce(&mut tar::Builder<Vec<u8>>),
    ) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (path, data, mode) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(*mode);
            h.set_entry_type(tar::EntryType::Regular);
            b.append_data(&mut h, format!("repo-main/{path}"), *data)
                .unwrap();
        }
        extra(&mut b);
        let tar_bytes = b.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn specs_parse_and_bad_ones_fail_loudly() {
        let ok = parse_bundles(&["skills=acme/cfg:skills".into(), "all=acme/cfg".into()]).unwrap();
        assert_eq!(ok[0].repo, "acme/cfg");
        assert_eq!(ok[0].path, "skills");
        assert_eq!(ok[1].path, "");
        for bad in [
            "noequals",
            "Bad Name=acme/cfg",
            "x=onlyrepo",
            "x=acme/cfg:../etc",
            "x=a/b/c",
        ] {
            assert!(
                parse_bundles(&[bad.to_string()]).is_err(),
                "{bad} should fail"
            );
        }
        assert!(parse_bundles(&["a=acme/x".into(), "a=acme/y".into()])
            .unwrap_err()
            .contains("duplicate"));
    }

    #[test]
    fn snapshot_keeps_hashes_modes_and_the_subpath() {
        let raw = archive(
            &[
                ("skills/a/SKILL.md", b"# a\n", 0o644),
                ("skills/a/run.sh", b"#!/bin/sh\n", 0o755),
                (
                    "skills/a/pic.png",
                    &[0x89, 0x50, 0x4e, 0x47, 0xff, 0x00],
                    0o664,
                ),
                ("other/x.txt", b"x", 0o644),
            ],
            |_| {},
        );
        let s = snapshot_from_archive(&raw, "skills/a", 1024, 4096).unwrap();
        let by: std::collections::BTreeMap<_, _> =
            s.files.iter().map(|f| (f.path.as_str(), f)).collect();
        assert_eq!(by.len(), 3, "{:?}", by.keys());
        assert_eq!(by["run.sh"].mode, "0755");
        assert_eq!(by["SKILL.md"].mode, "0644");
        assert_eq!(by["pic.png"].mode, "0644");
        assert_eq!(by["SKILL.md"].sha256, hex::encode(Sha256::digest(b"# a\n")));
        assert!(!by.contains_key("x.txt"));
        // the revision is stable and changes with content
        let again = snapshot_from_archive(&raw, "skills/a", 1024, 4096).unwrap();
        assert_eq!(s.revision, again.revision);
        let changed = archive(&[("skills/a/SKILL.md", b"# b\n", 0o644)], |_| {});
        assert_ne!(
            s.revision,
            snapshot_from_archive(&changed, "skills/a", 1024, 4096)
                .unwrap()
                .revision
        );
    }

    #[test]
    fn a_single_file_bundle_and_the_whole_repo() {
        let raw = archive(
            &[("agents.md", b"rules", 0o644), ("hosts/h.md", b"h", 0o644)],
            |_| {},
        );
        let one = snapshot_from_archive(&raw, "agents.md", 100, 100).unwrap();
        assert_eq!(one.files.len(), 1);
        assert_eq!(one.files[0].path, "agents.md");
        let all = snapshot_from_archive(&raw, "", 100, 100).unwrap();
        assert_eq!(all.files.len(), 2);
    }

    #[test]
    fn links_oversize_files_and_oversize_bundles_are_never_served() {
        let raw = archive(
            &[("big.bin", &[7u8; 50], 0o644), ("ok.txt", b"ok", 0o644)],
            |b| {
                let mut h = tar::Header::new_gnu();
                h.set_size(0);
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_link_name("/etc/passwd").unwrap();
                b.append_data(&mut h, "repo-main/link", &b""[..]).unwrap();
            },
        );
        let s = snapshot_from_archive(&raw, "", 10, 100).unwrap();
        assert_eq!(s.files.len(), 1);
        assert_eq!(s.files[0].path, "ok.txt");
        let reasons: Vec<_> = s
            .skipped
            .iter()
            .map(|k| (k.path.as_str(), k.reason.as_str()))
            .collect();
        assert!(reasons
            .iter()
            .any(|(p, r)| *p == "big.bin" && r.contains("DIST_MAX_FILE_BYTES")));
        assert!(reasons
            .iter()
            .any(|(p, r)| *p == "link" && r.contains("link")));
        // total size above the bundle cap is an error, not a partial bundle
        let two = archive(
            &[("a", &[1u8; 40], 0o644), ("b", &[2u8; 40], 0o644)],
            |_| {},
        );
        assert!(snapshot_from_archive(&two, "", 100, 60)
            .unwrap_err()
            .contains("DIST_MAX_BUNDLE_BYTES"));
    }

    #[test]
    fn path_rules() {
        assert!(safe_rel_path("a/b.md"));
        for bad in ["", "/a", "a/../b", "a//b", "./a", "a\\b", "a/."] {
            assert!(!safe_rel_path(bad), "{bad:?}");
        }
    }
}
