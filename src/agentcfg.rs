//! The `agent-config` module: the homelab's rules, host notes and skills, served over MCP.
//!
//! Git is the store (one repository, `AGENT_CONFIG_REPO`, laid out as `rules/agents.md`,
//! `hosts/<host>.md` and `skills/<name>/SKILL.md` + reference files) and rustyMind is the only
//! door to it: hosts and agents never clone it. Reading is four tools:
//!
//! * `rules_get`: the shared rules plus the caller's host note, rendered like the old
//!   `mem render` (so the output can be compared byte for byte),
//! * `host_note_get`: the host note alone,
//! * `skill`: one skill's instructions; its **description carries the index of the skills the
//!   caller may use**, generated per caller on every tool listing, so a model sees the
//!   triggers without any local file,
//! * `skill_file`: one reference file of a skill, paged when large.
//!
//! A skill's frontmatter may carry `audience` (principal names; empty or `*` = everyone, an admin
//! sees all) and `hosts` (only listed for tokens bound to one of these hosts). A repository that
//! cannot be reached is served from the last good copy, flagged as stale.
//!
//! The pure parts (frontmatter, snapshot, render, visibility, index) are plain functions with
//! unit tests; the tools at the bottom add the access rules.

use crate::dist::{snapshot_from_archive, Snapshot};
use crate::identity::{valid_host_name, Principal};
use crate::mcp::{error_json, principal_of, RustyMind};
use axum::http::request::Parts;
use rmcp::handler::server::tool::Extension as McpExtension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a parsed snapshot is reused before the repository is asked again.
const CACHE_TTL: Duration = Duration::from_secs(30);
/// Longest description shown in the index, and how many skills the description lists.
const INDEX_DESCRIPTION_CHARS: usize = 300;
const INDEX_MAX_SKILLS: usize = 60;
/// `skill_file` pages: default and largest page, in bytes.
const PAGE_DEFAULT: usize = 60_000;
const PAGE_MAX: usize = 200_000;

// --- frontmatter ----------------------------------------------------------------------

/// Split `---` frontmatter from the body. Understands `key: value`, quoted values, a bare
/// `key:` and the block forms `key: >-` / `key: |` (indented lines follow). Text without
/// frontmatter yields an empty map and the whole text.
pub fn parse_frontmatter(text: &str) -> (BTreeMap<String, String>, String) {
    let Some(rest) = text.strip_prefix("---\n") else {
        return (BTreeMap::new(), text.to_string());
    };
    let Some(end) = rest.find("\n---\n") else {
        return (BTreeMap::new(), text.to_string());
    };
    let mut meta = BTreeMap::new();
    let lines: Vec<&str> = rest[..end].lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        let (k, v) = if let Some((k, v)) = line.split_once(": ") {
            (k.trim().to_string(), v.trim().to_string())
        } else if let Some(k) = line.strip_suffix(':') {
            (k.trim().to_string(), String::new())
        } else {
            continue;
        };
        if k.is_empty() || k.starts_with(' ') {
            continue;
        }
        let v = if matches!(v.as_str(), ">" | ">-" | "|" | "|-") {
            let folded = v.starts_with('>');
            let mut block: Vec<String> = Vec::new();
            while i < lines.len() && (lines[i].starts_with(' ') || lines[i].is_empty()) {
                block.push(lines[i].trim().to_string());
                i += 1;
            }
            block
                .join(if folded { " " } else { "\n" })
                .trim()
                .to_string()
        } else {
            let b = v.as_bytes();
            if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
                // YAML double-quoted: \" and \\ are the escapes the writer produces
                v[1..v.len() - 1]
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\")
            } else if b.len() >= 2 && b[0] == b'\'' && b[b.len() - 1] == b'\'' {
                v[1..v.len() - 1].to_string()
            } else {
                v
            }
        };
        meta.insert(k, v);
    }
    (meta, rest[end + 5..].to_string())
}

/// `[a, b]`, `a, b` or `a;b` as a list of trimmed, non-empty items.
fn parse_list(v: &str) -> Vec<String> {
    v.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split([',', ';'])
        .map(|x| x.trim().trim_matches(|c| c == '"' || c == '\'').to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

// --- the snapshot ---------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct SkillFile {
    /// Relative to the skill's directory.
    pub path: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct Skill {
    pub name: String,
    pub description: String,
    /// Principal names that may use it; empty = everyone.
    pub audience: Vec<String>,
    /// Hosts it is listed for; empty = every host.
    pub hosts: Vec<String>,
    pub origin: String,
    /// `SKILL.md` without its frontmatter.
    pub body: String,
    /// Every other file of the skill directory.
    pub files: Vec<SkillFile>,
}

#[derive(Debug, Clone, Default)]
pub struct ConfigSnapshot {
    pub revision: String,
    /// `rules/agents.md`, raw (frontmatter included).
    pub rules: String,
    /// `hosts/<name>.md`, raw.
    pub hosts: BTreeMap<String, String>,
    pub skills: BTreeMap<String, Skill>,
    /// Skills that could not be read, with the reason (never served).
    pub problems: Vec<String>,
    /// Names of archived skills.
    pub archived: Vec<String>,
}

fn valid_skill_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

/// Group the files of the repository into rules, host notes and skills.
pub fn config_from_files(snap: &Snapshot) -> ConfigSnapshot {
    let mut out = ConfigSnapshot {
        revision: snap.revision.clone(),
        ..Default::default()
    };
    let mut skill_files: BTreeMap<String, Vec<SkillFile>> = BTreeMap::new();
    for f in &snap.files {
        let text = || String::from_utf8_lossy(&f.data).to_string();
        if f.path == "rules/agents.md" {
            out.rules = text();
        } else if let Some(h) = f
            .path
            .strip_prefix("hosts/")
            .and_then(|r| r.strip_suffix(".md"))
        {
            if valid_host_name(h) && !h.is_empty() {
                out.hosts.insert(h.to_string(), text());
            }
        } else if let Some(rest) = f.path.strip_prefix("skills/") {
            if let Some((name, rel)) = rest.split_once('/') {
                skill_files
                    .entry(name.to_string())
                    .or_default()
                    .push(SkillFile {
                        path: rel.to_string(),
                        data: f.data.clone(),
                    });
            }
        }
    }
    for (name, files) in skill_files {
        if !valid_skill_name(&name) {
            out.problems.push(format!(
                "skills/{name}: a skill directory is named with a-z, 0-9, '-' or '_'"
            ));
            continue;
        }
        let Some(md) = files.iter().find(|f| f.path == "SKILL.md") else {
            out.problems.push(format!("skills/{name}: no SKILL.md"));
            continue;
        };
        let (meta, body) = parse_frontmatter(&String::from_utf8_lossy(&md.data));
        if meta.get("name").is_some_and(|n| n != &name) {
            out.problems.push(format!(
                "skills/{name}: frontmatter name {:?} differs from the directory",
                meta["name"]
            ));
            continue;
        }
        let description = meta.get("description").cloned().unwrap_or_default();
        if description.trim().is_empty() {
            out.problems.push(format!(
                "skills/{name}: no description (the index needs one)"
            ));
            continue;
        }
        if meta.get("archived").is_some_and(|a| !a.trim().is_empty()) {
            out.archived.push(name);
            continue;
        }
        out.skills.insert(
            name.clone(),
            Skill {
                name,
                description: description.split_whitespace().collect::<Vec<_>>().join(" "),
                audience: meta
                    .get("audience")
                    .map(|v| parse_list(v))
                    .unwrap_or_default(),
                hosts: meta.get("hosts").map(|v| parse_list(v)).unwrap_or_default(),
                origin: meta.get("origin").cloned().unwrap_or_default(),
                body: body.trim_start_matches('\n').to_string(),
                files: files.into_iter().filter(|f| f.path != "SKILL.md").collect(),
            },
        );
    }
    out
}

// --- rendering the rules --------------------------------------------------------------

/// Drop `## <heading>` sections whose heading starts with one of `prefixes` (a host note's
/// frontmatter `skip-sections: a; b`).
fn drop_sections(body: &str, prefixes: &[String]) -> String {
    if prefixes.is_empty() {
        return body.to_string();
    }
    let mut out: Vec<&str> = Vec::new();
    let mut skipping = false;
    for line in body.split('\n') {
        if let Some(h) = line.strip_prefix("## ") {
            skipping = prefixes.iter().any(|p| h.starts_with(p.as_str()));
        }
        if !skipping {
            out.push(line);
        }
    }
    out.join("\n")
}

/// The caller's rules: shared rules (minus the sections the host note skips), then the host
/// note. Same text as `mem render` without its "generated" marker line.
pub fn render_rules(cfg: &ConfigSnapshot, host: Option<&str>) -> String {
    let (_, body) = parse_frontmatter(&cfg.rules);
    let note = host
        .and_then(|h| cfg.hosts.get(h))
        .map(|raw| parse_frontmatter(raw));
    let skip: Vec<String> = note
        .as_ref()
        .and_then(|(m, _)| m.get("skip-sections"))
        .map(|v| {
            v.split(';')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let body = drop_sections(&body, &skip);
    let mut parts: Vec<String> = Vec::new();
    parts.push(match host {
        Some(h) => format!("# AGENTS.md - Agent instructions for the /data workspace\n\nThis server is {h}.\n"),
        None => "# AGENTS.md - Agent instructions for the /data workspace\n\nThis token is not bound to a host, so there is no host note (pass `host` to get one).\n".to_string(),
    });
    parts.push(body.trim_matches('\n').to_string());
    if let (Some(h), Some((_, nb))) = (host, note.as_ref()) {
        parts.push(format!(
            "## Host-specific notes ({h})\n\n{}",
            nb.trim_matches('\n')
        ));
    }
    format!("{}\n", parts.join("\n\n"))
}

// --- who sees which skill -------------------------------------------------------------

/// May `p` use the skill? An admin sees everything; otherwise `audience` decides.
pub fn skill_visible(s: &Skill, p: &Principal) -> bool {
    p.admin || s.audience.is_empty() || s.audience.iter().any(|a| a == "*" || a == &p.name)
}

/// Is the skill part of `p`'s index? Visible, and not restricted to other hosts.
pub fn skill_listed(s: &Skill, p: &Principal) -> bool {
    skill_visible(s, p) && (s.hosts.is_empty() || p.host.is_empty() || s.hosts.contains(&p.host))
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

const SKILL_TOOL_INTRO: &str = "Load a skill: a short, tested procedure for a kind of task, kept central so every agent works the same way. When the user's request matches one of the skills below, call this tool with its name BEFORE you start and follow what it says; call it with no name to list the skills again. Reference files named in a skill are loaded with skill_file.";

/// The description of the `skill` tool for one caller: the intro plus one line per skill.
pub fn index_description(cfg: Option<&ConfigSnapshot>, p: &Principal) -> String {
    let Some(cfg) = cfg else {
        return format!("{SKILL_TOOL_INTRO} (The skill list could not be loaded right now: call with no name to try again.)");
    };
    let mut listed: Vec<&Skill> = cfg.skills.values().filter(|s| skill_listed(s, p)).collect();
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    if listed.is_empty() {
        return format!("{SKILL_TOOL_INTRO} There are no skills for you right now.");
    }
    let mut out = format!("{SKILL_TOOL_INTRO} Skills you may use:");
    for s in listed.iter().take(INDEX_MAX_SKILLS) {
        out.push_str(&format!(
            "\n- {}: {}",
            s.name,
            clip(&s.description, INDEX_DESCRIPTION_CHARS)
        ));
    }
    if listed.len() > INDEX_MAX_SKILLS {
        out.push_str(&format!(
            "\n- ... and {} more: call with no name to list them all.",
            listed.len() - INDEX_MAX_SKILLS
        ));
    }
    out
}

// --- the cache ------------------------------------------------------------------------

struct Cached {
    repo: String,
    at: Instant,
    snap: Arc<ConfigSnapshot>,
}

/// The parsed repository, reused for a short time and served stale when the repository
/// cannot be reached.
#[derive(Default)]
pub struct AgentConfigCache(Mutex<Option<Cached>>);

impl AgentConfigCache {
    fn fresh(&self, repo: &str) -> Option<Arc<ConfigSnapshot>> {
        let g = self.0.lock().unwrap();
        g.as_ref()
            .filter(|c| c.repo == repo && c.at.elapsed() < CACHE_TTL)
            .map(|c| c.snap.clone())
    }
    fn stale(&self, repo: &str) -> Option<Arc<ConfigSnapshot>> {
        let g = self.0.lock().unwrap();
        g.as_ref()
            .filter(|c| c.repo == repo)
            .map(|c| c.snap.clone())
    }
    /// Forget the parsed copy (after a write), so the next read asks the repository.
    pub fn invalidate(&self) {
        *self.0.lock().unwrap() = None;
    }
    fn put(&self, repo: &str, snap: Arc<ConfigSnapshot>) {
        *self.0.lock().unwrap() = Some(Cached {
            repo: repo.to_string(),
            at: Instant::now(),
            snap,
        });
    }
}

impl RustyMind {
    /// The configuration repository as a snapshot, and whether it is the last good copy
    /// because the repository could not be read now.
    pub(crate) async fn agent_config(&self) -> Result<(Arc<ConfigSnapshot>, bool), String> {
        let live = self.cfg.live_settings();
        let repo = live.agent_config_repo.clone();
        if repo.is_empty() {
            return Err(
                "the agent-config module has no repository: set AGENT_CONFIG_REPO (owner/repo)"
                    .to_string(),
            );
        }
        if let Some(s) = self.agentcfg.fresh(&repo) {
            return Ok((s, false));
        }
        let fetched: Result<Arc<ConfigSnapshot>, String> = async {
            let raw = self
                .git
                .tarball(&repo)
                .await
                .map_err(|e| format!("{repo}: {e:#}"))?
                .ok_or_else(|| format!("{repo}: the repository has no commits yet"))?;
            let (max_file, max_bundle) = (live.dist_max_file_bytes, live.dist_max_bundle_bytes);
            let snap = tokio::task::spawn_blocking(move || {
                snapshot_from_archive(&raw, "", max_file, max_bundle)
            })
            .await
            .map_err(|e| format!("snapshot task: {e}"))??;
            Ok(Arc::new(config_from_files(&snap)))
        }
        .await;
        match fetched {
            Ok(s) => {
                for p in &s.problems {
                    tracing::warn!("agent-config: {p}");
                }
                self.agentcfg.put(&repo, s.clone());
                Ok((s, false))
            }
            Err(e) => match self.agentcfg.stale(&repo) {
                Some(s) => {
                    tracing::warn!("agent-config: serving the last good copy: {e}");
                    Ok((s, true))
                }
                None => Err(e),
            },
        }
    }

    /// The `skill` tool's description for this caller, or the plain intro when the repository
    /// cannot be read (listing tools must never fail because of it).
    pub(crate) async fn skill_tool_description(&self, parts: &Parts) -> Option<String> {
        let principal = principal_of(parts).ok()?;
        let cfg = self.agent_config().await.ok().map(|(s, _)| s);
        Some(index_description(cfg.as_deref(), &principal))
    }
}

/// Which host's notes does this caller get? A token bound to a host gets its own (an admin may
/// ask for another); an unbound token may name one.
pub fn resolve_host(p: &Principal, asked: Option<&str>) -> Result<Option<String>, String> {
    let asked = asked.map(str::trim).filter(|h| !h.is_empty());
    if let Some(h) = asked {
        if !valid_host_name(h) {
            return Err(format!("{h:?} is not a host name"));
        }
    }
    if p.host.is_empty() {
        return Ok(asked.map(str::to_string));
    }
    match asked {
        Some(h) if h != p.host && !p.admin => Err(format!(
            "this token is bound to host {}; it cannot ask for {h}",
            p.host
        )),
        Some(h) => Ok(Some(h.to_string())),
        None => Ok(Some(p.host.clone())),
    }
}

/// A page of `data` as text: `offset`/`limit` in bytes, moved to character boundaries.
pub fn page_text(data: &[u8], offset: usize, limit: usize) -> Result<String, String> {
    let text = std::str::from_utf8(data)
        .map_err(|_| "this file is not text and cannot be shown".to_string())?;
    let limit = limit.clamp(1, PAGE_MAX);
    let mut start = offset.min(text.len());
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let mut end = (start + limit).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = text[start..end].to_string();
    if end < text.len() {
        out.push_str(&format!(
            "\n[... showing bytes {start}-{end} of {}; call again with offset={end} for the rest]\n",
            text.len()
        ));
    }
    Ok(out)
}

// --- tools ----------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct RulesParams {
    /// Host name whose notes to add (for example laptop). Leave out to use the host your token
    /// is bound to.
    #[serde(default)]
    pub host: Option<String>,
    /// Return structured JSON (for the web interface and scripts) instead of the plain text.
    #[serde(default)]
    pub json: Option<bool>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SkillParams {
    /// Name of the skill to load, as listed in this tool's description. Leave out to list the
    /// skills you may use.
    #[serde(default)]
    pub name: Option<String>,
    /// Return structured JSON (audience, hosts, files, the body) instead of the plain text.
    #[serde(default)]
    pub json: Option<bool>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SkillFileParams {
    /// The skill's name.
    pub name: String,
    /// File path inside the skill, exactly as the skill lists it (for example references/api.md).
    pub path: String,
    /// Byte offset to start at (default 0), for files longer than one page.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Page size in bytes (default 60000, at most 200000).
    #[serde(default)]
    pub limit: Option<usize>,
}

fn stale_note(stale: bool) -> &'static str {
    if stale {
        "<!-- rustyMind could not reach the configuration repository and served the last good copy -->\n"
    } else {
        ""
    }
}

#[tool_router(router = agentcfg_tool_router, vis = "pub(crate)")]
impl RustyMind {
    #[tool(
        description = "The agent rules for this host: the shared rules plus the note of the host your token is bound to, as one text. Call it at the start of every session and follow it."
    )]
    pub(crate) async fn rules_get(
        &self,
        Parameters(p): Parameters<RulesParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let host = match resolve_host(&principal, p.host.as_deref()) {
            Ok(h) => h,
            Err(e) => return error_json(&e),
        };
        let (cfg, stale) = match self.agent_config().await {
            Ok(c) => c,
            Err(e) => return error_json(&e),
        };
        if cfg.rules.is_empty() {
            return error_json("the repository has no rules/agents.md");
        }
        self.vault
            .audit_action(&principal.name, "rules-get", host.as_deref().unwrap_or("-"));
        if p.json.unwrap_or(false) {
            // The editable sources go only to an admin; anyone else gets the render, and the note
            // of the host they are bound to.
            let notes: BTreeMap<&String, &String> = cfg
                .hosts
                .iter()
                .filter(|(h, _)| {
                    principal.admin || (!principal.host.is_empty() && **h == principal.host)
                })
                .collect();
            return serde_json::json!({
                "host": host,
                "rendered": render_rules(&cfg, host.as_deref()),
                "stale": stale,
                "can_edit": principal.admin,
                "shared": if principal.admin { Some(cfg.rules.clone()) } else { None },
                "notes": notes,
                "hosts_with_note": cfg.hosts.keys().collect::<Vec<_>>(),
            })
            .to_string();
        }
        format!(
            "{}{}",
            stale_note(stale),
            render_rules(&cfg, host.as_deref())
        )
    }

    #[tool(
        description = "The note of one host on its own (the part of the rules that is specific to it). Leave host out for the host your token is bound to."
    )]
    pub(crate) async fn host_note_get(
        &self,
        Parameters(p): Parameters<RulesParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let host = match resolve_host(&principal, p.host.as_deref()) {
            Ok(Some(h)) => h,
            Ok(None) => return error_json("this token is not bound to a host: pass host"),
            Err(e) => return error_json(&e),
        };
        let (cfg, stale) = match self.agent_config().await {
            Ok(c) => c,
            Err(e) => return error_json(&e),
        };
        match cfg.hosts.get(&host) {
            Some(raw) => format!(
                "{}{}",
                stale_note(stale),
                parse_frontmatter(raw).1.trim_matches('\n')
            ),
            None => error_json(&format!(
                "no note for host {host} (hosts with a note: {})",
                cfg.hosts.keys().cloned().collect::<Vec<_>>().join(", ")
            )),
        }
    }

    #[tool(
        description = "Load a skill (this description is replaced with the list of your skills)."
    )]
    pub(crate) async fn skill(
        &self,
        Parameters(p): Parameters<SkillParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let (cfg, stale) = match self.agent_config().await {
            Ok(c) => c,
            Err(e) => return error_json(&e),
        };
        let name = p.name.as_deref().map(str::trim).filter(|n| !n.is_empty());
        let as_json = p.json.unwrap_or(false);
        let Some(name) = name else {
            if as_json {
                let skills: Vec<serde_json::Value> = cfg
                    .skills
                    .values()
                    .filter(|s| skill_listed(s, &principal))
                    .map(|s| {
                        serde_json::json!({
                            "name": s.name, "description": s.description,
                            "audience": s.audience, "hosts": s.hosts, "origin": s.origin,
                            "files": s.files.len(),
                        })
                    })
                    .collect();
                return serde_json::json!({"skills": skills, "stale": stale}).to_string();
            }
            let mut out = String::from(stale_note(stale));
            let mut any = false;
            for s in cfg.skills.values().filter(|s| skill_listed(s, &principal)) {
                any = true;
                out.push_str(&format!("- {}: {}\n", s.name, s.description));
            }
            if !any {
                out.push_str("There are no skills for you right now.\n");
            }
            return out;
        };
        let Some(skill) = cfg
            .skills
            .get(name)
            .filter(|s| skill_visible(s, &principal))
        else {
            let known: Vec<&str> = cfg
                .skills
                .values()
                .filter(|s| skill_listed(s, &principal))
                .map(|s| s.name.as_str())
                .collect();
            return error_json(&format!(
                "no skill {name:?} for you (available: {})",
                known.join(", ")
            ));
        };
        self.vault
            .audit_action(&principal.name, "skill-get", &skill.name);
        if as_json {
            return serde_json::json!({
                "name": skill.name, "description": skill.description,
                "audience": skill.audience, "hosts": skill.hosts, "origin": skill.origin,
                "body": skill.body, "stale": stale,
                "files": skill.files.iter().map(|f| serde_json::json!({"path": f.path, "size": f.data.len()})).collect::<Vec<_>>(),
            })
            .to_string();
        }
        let mut out = format!(
            "{}# Skill: {} (configuration revision {}{})\n\n{}\n",
            stale_note(stale),
            skill.name,
            cfg.revision,
            if skill.origin.is_empty() {
                String::new()
            } else {
                format!(", origin: {}", skill.origin)
            },
            skill.body.trim_end()
        );
        if !skill.files.is_empty() {
            out.push_str("\n---\nReference files of this skill (load one with skill_file):\n");
            for f in &skill.files {
                out.push_str(&format!("- {} ({} bytes)\n", f.path, f.data.len()));
            }
        }
        out
    }

    #[tool(
        description = "One reference file of a skill (as listed by the skill), as text. Long files come in pages: pass offset to continue. Scripts are returned as text; write them to a temporary file to run them."
    )]
    pub(crate) async fn skill_file(
        &self,
        Parameters(p): Parameters<SkillFileParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let (cfg, stale) = match self.agent_config().await {
            Ok(c) => c,
            Err(e) => return error_json(&e),
        };
        let Some(skill) = cfg
            .skills
            .get(p.name.trim())
            .filter(|s| skill_visible(s, &principal))
        else {
            return error_json(&format!("no skill {:?} for you", p.name));
        };
        let path = p.path.trim().trim_start_matches("./");
        let Some(file) = skill.files.iter().find(|f| f.path == path) else {
            return error_json(&format!(
                "skill {} has no file {path:?} (files: {})",
                skill.name,
                skill
                    .files
                    .iter()
                    .map(|f| f.path.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        };
        match page_text(
            &file.data,
            p.offset.unwrap_or(0),
            p.limit.unwrap_or(PAGE_DEFAULT),
        ) {
            Ok(t) => {
                self.vault.audit_action(
                    &principal.name,
                    "skill-file",
                    &format!("{}/{}", skill.name, file.path),
                );
                format!("{}{t}", stale_note(stale))
            }
            Err(e) => error_json(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dist::DistFile;

    fn file(path: &str, text: &str) -> DistFile {
        DistFile {
            path: path.to_string(),
            mode: "0644",
            size: text.len() as u64,
            sha256: String::new(),
            data: text.as_bytes().to_vec(),
        }
    }

    fn repo() -> ConfigSnapshot {
        let snap = Snapshot {
            files: vec![
                file("rules/agents.md", "---\nkind: agents\n---\n\n## One\n\nshared one\n\n## Two\n\nshared two\n"),
                file("hosts/laptop.md", "---\nkind: host\nskip-sections: Two\n---\nlaptop note\n"),
                file("hosts/plain.md", "plain note\n"),
                file("skills/alpha/SKILL.md", "---\nname: \"alpha\"\ndescription: \"Use when alpha things come up.\"\n---\n\n# Alpha\n\nstep 1\n"),
                file("skills/alpha/references/api.md", "api text\n"),
                file("skills/beta/SKILL.md", "---\nname: beta\ndescription: >-\n  Use when beta,\n  folded over two lines.\naudience: [carol, carol-agent]\n---\nbeta body\n"),
                file("skills/gamma/SKILL.md", "---\nname: gamma\ndescription: Use when on a Mac.\nhosts: laptop, notebook\n---\ngamma body\n"),
                file("skills/broken/SKILL.md", "---\nname: other\ndescription: x\n---\nbody\n"),
                file("skills/nodesc/SKILL.md", "---\nname: nodesc\n---\nbody\n"),
                file("skills/empty/notes.txt", "no skill file\n"),
            ],
            skipped: vec![],
            revision: "rev1".into(),
        };
        config_from_files(&snap)
    }

    fn who(name: &str, admin: bool, host: &str) -> Principal {
        Principal {
            name: name.into(),
            admin,
            collections: vec![],
            write_repos: vec![],
            modules: vec![],
            bundles: vec![],
            operator: false,
            host: host.into(),
        }
    }

    #[test]
    fn frontmatter_handles_quotes_blocks_and_missing_frontmatter() {
        let (m, body) = parse_frontmatter(
            "---\na: 1\nb: \"two words\"\nc: >-\n  folded\n  text\nd:\n---\nrest\n",
        );
        assert_eq!(m["a"], "1");
        assert_eq!(m["b"], "two words");
        assert_eq!(m["c"], "folded text");
        assert_eq!(m["d"], "");
        assert_eq!(body, "rest\n");
        let (m, body) = parse_frontmatter("no frontmatter\n");
        assert!(m.is_empty() && body == "no frontmatter\n");
        let (m, _) = parse_frontmatter("---\nunterminated\n");
        assert!(m.is_empty());
    }

    #[test]
    fn the_repository_is_grouped_and_bad_skills_are_reported_not_served() {
        let c = repo();
        assert_eq!(
            c.skills.keys().cloned().collect::<Vec<_>>(),
            ["alpha", "beta", "gamma"]
        );
        assert_eq!(
            c.hosts.keys().cloned().collect::<Vec<_>>(),
            ["laptop", "plain"]
        );
        assert_eq!(c.skills["alpha"].files.len(), 1);
        assert_eq!(c.skills["alpha"].body, "# Alpha\n\nstep 1\n");
        assert_eq!(
            c.skills["beta"].description,
            "Use when beta, folded over two lines."
        );
        assert_eq!(c.skills["beta"].audience, ["carol", "carol-agent"]);
        assert_eq!(c.skills["gamma"].hosts, ["laptop", "notebook"]);
        let p = c.problems.join(" | ");
        assert!(p.contains("broken") && p.contains("differs"), "{p}");
        assert!(p.contains("nodesc") && p.contains("no description"), "{p}");
        assert!(p.contains("empty") && p.contains("no SKILL.md"), "{p}");
    }

    #[test]
    fn rules_render_like_mem_render() {
        let c = repo();
        let t = render_rules(&c, Some("laptop"));
        assert_eq!(
            t,
            "# AGENTS.md - Agent instructions for the /data workspace\n\nThis server is laptop.\n\n\n## One\n\nshared one\n\n## Host-specific notes (laptop)\n\nlaptop note\n"
        );
        // a host with a note that skips nothing keeps every section
        let t = render_rules(&c, Some("plain"));
        assert!(t.contains("## Two\n\nshared two") && t.ends_with("plain note\n"));
        // a host without a note: only the shared rules
        let t = render_rules(&c, Some("nowhere"));
        assert!(t.contains("This server is nowhere.") && !t.contains("Host-specific"));
        // no host at all says so
        let t = render_rules(&c, None);
        assert!(t.contains("not bound to a host") && !t.contains("This server is"));
    }

    #[test]
    fn who_sees_which_skill() {
        let c = repo();
        let names = |p: &Principal| {
            c.skills
                .values()
                .filter(|s| skill_listed(s, p))
                .map(|s| s.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&who("dev-agent", false, "")),
            ["alpha", "gamma"],
            "unbound: audience-free skills, host filter off"
        );
        assert_eq!(
            names(&who("dev-agent", false, "server")),
            ["alpha"],
            "a host skill is hidden on another host"
        );
        assert_eq!(
            names(&who("dev-agent", false, "laptop")),
            ["alpha", "gamma"]
        );
        assert_eq!(
            names(&who("carol-agent", false, "")),
            ["alpha", "beta", "gamma"]
        );
        assert_eq!(
            names(&who("root", true, "server")),
            ["alpha", "beta"],
            "an admin sees every audience, the host filter still lists"
        );
        assert!(
            skill_visible(&c.skills["gamma"], &who("x", false, "server")),
            "loadable by name even when not listed"
        );
        assert!(!skill_visible(&c.skills["beta"], &who("x", false, "")));
    }

    #[test]
    fn the_index_is_per_caller_and_bounded() {
        let c = repo();
        let d = index_description(Some(&c), &who("carol-agent", false, ""));
        assert!(d.starts_with("Load a skill"));
        assert!(d.contains("\n- alpha: Use when alpha things come up."));
        assert!(d.contains("\n- beta: Use when beta, folded over two lines."));
        let other = index_description(Some(&c), &who("someone", false, ""));
        assert!(
            !other.contains("beta"),
            "audience-restricted skills are not even named"
        );
        assert!(index_description(None, &who("a", false, "")).contains("could not be loaded"));
        // a long description is clipped, a long list is cut
        let mut big = ConfigSnapshot::default();
        for i in 0..70 {
            big.skills.insert(
                format!("s{i:02}"),
                Skill {
                    name: format!("s{i:02}"),
                    description: "x".repeat(400),
                    ..Default::default()
                },
            );
        }
        let d = index_description(Some(&big), &who("a", false, ""));
        assert!(d.contains("... and 10 more"));
        assert!(d
            .lines()
            .filter(|l| l.starts_with("- s"))
            .all(|l| l.chars().count() < 320));
    }

    #[test]
    fn host_resolution_follows_the_binding() {
        assert_eq!(
            resolve_host(&who("a", false, "laptop"), None)
                .unwrap()
                .as_deref(),
            Some("laptop")
        );
        assert!(
            resolve_host(&who("a", false, "laptop"), Some("server")).is_err(),
            "a bound token cannot read another host"
        );
        assert_eq!(
            resolve_host(&who("a", false, "laptop"), Some("laptop"))
                .unwrap()
                .as_deref(),
            Some("laptop")
        );
        assert_eq!(
            resolve_host(&who("root", true, "laptop"), Some("server"))
                .unwrap()
                .as_deref(),
            Some("server")
        );
        assert_eq!(
            resolve_host(&who("a", false, ""), Some("server"))
                .unwrap()
                .as_deref(),
            Some("server")
        );
        assert_eq!(resolve_host(&who("a", false, ""), None).unwrap(), None);
        assert!(resolve_host(&who("a", false, ""), Some("../etc")).is_err());
    }

    #[test]
    fn pages_follow_character_boundaries_and_refuse_binaries() {
        let text = "aé".repeat(10); // 3 bytes per pair
        let first = page_text(text.as_bytes(), 0, 4).unwrap();
        assert!(
            first.starts_with("aé") && first.contains("offset="),
            "{first}"
        );
        let all = page_text(text.as_bytes(), 0, 1000).unwrap();
        assert_eq!(all, text);
        assert_eq!(page_text(text.as_bytes(), 1000, 10).unwrap(), "");
        assert!(page_text(&[0xff, 0xfe, 0x00], 0, 10)
            .unwrap_err()
            .contains("not text"));
    }
}
