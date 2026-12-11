//! The `agent-config-write` module: change the rules, host notes and skills of the
//! `agent-config` repository through MCP, the only way they change.
//!
//! Every write is a commit by the shared writer identity with a `Written-by: <user>` trailer,
//! secret-scanned and validated first. Who may write what:
//!
//! * `rules_set`: the shared rules; admins only.
//! * `host_note_set`: a host's note; admins, or a token bound to that host (its own note).
//! * `skill_put`, `skill_file_put`, `skill_archive`: a skill. A non-admin may only create and change
//!   skills whose `audience` is exactly itself; a shared skill (`audience` empty or `*`) or one that
//!   belongs to someone else needs an admin.
//!
//! The pure parts (rendering, validation, the permission rule) are plain functions with tests.

use crate::agentcfg::parse_frontmatter;
use crate::identity::{valid_host_name, Principal};
use crate::mcp::{error_json, principal_of, RustyMind};
use axum::http::request::Parts;
use rmcp::handler::server::tool::Extension as McpExtension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use serde_json::json;
use std::sync::Arc;

const MAX_RULES_BYTES: usize = 60_000;
const MAX_NOTE_BYTES: usize = 40_000;
const MAX_SKILL_BODY_BYTES: usize = 100_000;
const MAX_FILE_BYTES: usize = 200_000;
const MAX_SKILL_FILES: usize = 40;
const MIN_DESCRIPTION: usize = 20;
const MAX_DESCRIPTION: usize = 400;

// --- pure parts -----------------------------------------------------------------------

fn valid_skill_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

/// A principal name or `*` as written in `audience` / `hosts`.
fn valid_party(n: &str) -> bool {
    n == "*"
        || (!n.is_empty()
            && n.len() <= 64
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
}

/// A file path inside a skill: relative, no `.`/`..`/empty part, no backslash, not `SKILL.md`.
pub fn valid_skill_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && p != "SKILL.md"
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.contains('\0')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// The description as the index shows it: one line, and it must be a trigger ("Use when ...").
pub fn clean_description(d: &str) -> Result<String, String> {
    let d = d.split_whitespace().collect::<Vec<_>>().join(" ");
    let n = d.chars().count();
    if !(MIN_DESCRIPTION..=MAX_DESCRIPTION).contains(&n) {
        return Err(format!(
            "the description must be {MIN_DESCRIPTION}-{MAX_DESCRIPTION} characters (it is the skill's trigger in the index)"
        ));
    }
    if !d.starts_with("Use when") {
        return Err("the description must start with \"Use when\": say when the skill applies, not what it contains".into());
    }
    Ok(d)
}

fn quote(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `SKILL.md` text: frontmatter (name, description, and only the fields that are set) + body.
pub fn render_skill_md(
    name: &str,
    description: &str,
    audience: &[String],
    hosts: &[String],
    origin: &str,
    archived: &str,
    body: &str,
) -> String {
    let mut fm = format!("---\nname: {name}\ndescription: {}\n", quote(description));
    if !audience.is_empty() {
        fm.push_str(&format!("audience: [{}]\n", audience.join(", ")));
    }
    if !hosts.is_empty() {
        fm.push_str(&format!("hosts: [{}]\n", hosts.join(", ")));
    }
    if !origin.is_empty() {
        fm.push_str(&format!("origin: {}\n", quote(origin)));
    }
    if !archived.is_empty() {
        fm.push_str(&format!(
            "archived: {}\n",
            quote(&archived.split_whitespace().collect::<Vec<_>>().join(" "))
        ));
    }
    format!("{fm}---\n\n{}\n", body.trim_matches('\n'))
}

/// May `p` write a skill whose current audience is `existing` (None = it does not exist yet)
/// and whose new audience is `new`? An admin may; anyone else only a skill that is theirs alone.
pub fn may_write_skill(
    p: &Principal,
    existing: Option<&[String]>,
    new: &[String],
) -> Result<(), String> {
    if p.admin {
        return Ok(());
    }
    let mine = |a: &[String]| a.len() == 1 && a[0] == p.name;
    if !mine(new) {
        return Err("a skill you write is private to you (audience: just your own name); an admin publishes shared skills".into());
    }
    match existing {
        Some(e) if !mine(e) => Err(
            "this skill is shared or belongs to someone else; only an admin may change it".into(),
        ),
        _ => Ok(()),
    }
}

/// May `p` write the note of `host`? An admin, or the token bound to that host.
pub fn may_write_host_note(p: &Principal, host: &str) -> Result<(), String> {
    if p.admin || (!p.host.is_empty() && p.host == host) {
        Ok(())
    } else if p.host.is_empty() {
        Err("only an admin, or a token bound to the host, may change a host note".into())
    } else {
        Err(format!(
            "this token is bound to host {}; it may change only that host's note",
            p.host
        ))
    }
}

fn parse_party_list(label: &str, v: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for x in v {
        let x = x.trim();
        if !valid_party(x) {
            return Err(format!("{label}: {x:?} is not a name"));
        }
        if !out.iter().any(|o| o == x) {
            out.push(x.to_string());
        }
    }
    Ok(out)
}

// --- tools ----------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct RulesSetParams {
    /// The complete new text of the shared rules (rules/agents.md), with or without frontmatter.
    pub text: String,
    /// Commit message (default: "rules: update agents.md").
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct HostNoteSetParams {
    /// The host name (letters, digits, '.', '_', '-').
    pub host: String,
    /// The complete new text of the host's note.
    pub text: String,
    /// Commit message (default: "host: update <host>").
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SkillPutParams {
    /// Skill name: lowercase letters, digits, '-' or '_' (also its directory).
    pub name: String,
    /// When the skill applies, one or two sentences starting with "Use when": the trigger in the index.
    pub description: String,
    /// The procedure, in markdown (the SKILL.md text without frontmatter).
    pub body: String,
    /// Who may use it: user names; empty means everyone. Admins only: a non-admin's skill is
    /// always private to the author.
    #[serde(default)]
    pub audience: Option<Vec<String>>,
    /// Only list it for tokens bound to one of these hosts.
    #[serde(default)]
    pub hosts: Option<Vec<String>>,
    /// Where it comes from (for example "external" for an imported skill).
    #[serde(default)]
    pub origin: Option<String>,
    /// Commit message.
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SkillFilePutParams {
    /// The skill's name (it must exist).
    pub name: String,
    /// Path inside the skill, for example references/api.md.
    pub path: String,
    /// The complete text of the file.
    pub content: String,
    /// Commit message.
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SkillArchiveParams {
    /// The skill's name.
    pub name: String,
    /// Why it is archived (shown in the file; the skill stays in git, history intact).
    pub reason: String,
}

fn msg(custom: &Option<String>, default: String) -> String {
    custom
        .as_deref()
        .map(|m| m.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|m| !m.is_empty())
        .map(|m| m.chars().take(120).collect())
        .unwrap_or(default)
}

impl RustyMind {
    /// The repository, the writer and the caller, or why a write cannot happen.
    fn config_writer(
        &self,
        parts: &Parts,
    ) -> Result<(String, &crate::write::Writer, Arc<Principal>), String> {
        let principal = principal_of(parts)?;
        let repo = self.cfg.live_settings().agent_config_repo.clone();
        if repo.is_empty() {
            return Err("the agent-config module has no repository: set AGENT_CONFIG_REPO".into());
        }
        let writer = self
            .writer
            .as_ref()
            .ok_or("writes are disabled on this server (no writer token)")?;
        Ok((repo, writer, principal))
    }

    /// After a write: the next read must see it.
    fn config_changed(&self, repo: &str) {
        self.git.forget(repo);
        self.agentcfg.invalidate();
    }

    /// The audience and archived flag of a skill as stored in git (authoritative, not the cache).
    async fn stored_skill(
        &self,
        writer: &crate::write::Writer,
        repo: &str,
        name: &str,
    ) -> Result<Option<(Vec<String>, String)>, String> {
        let raw = writer
            .read_text_file(repo, &format!("skills/{name}/SKILL.md"))
            .await
            .map_err(|e| format!("{e:#}"))?;
        Ok(raw.map(|t| {
            let (meta, _) = parse_frontmatter(&t);
            let audience = meta
                .get("audience")
                .map(|v| {
                    v.trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .split([',', ';'])
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            (audience, meta.get("archived").cloned().unwrap_or_default())
        }))
    }
}

#[tool_router(router = agentcfg_write_tool_router, vis = "pub(crate)")]
impl RustyMind {
    #[tool(
        description = "Replace the shared agent rules (rules/agents.md) with a new complete text (admin only). Committed through the audited write point; refused if it holds a secret."
    )]
    pub(crate) async fn rules_set(
        &self,
        Parameters(p): Parameters<RulesSetParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let (repo, writer, principal) = match self.config_writer(&parts) {
            Ok(x) => x,
            Err(e) => return error_json(&e),
        };
        if !principal.admin {
            return error_json("only an admin may change the shared rules");
        }
        if p.text.trim().is_empty() || p.text.len() > MAX_RULES_BYTES {
            return error_json(&format!(
                "the rules must be non-empty and at most {MAX_RULES_BYTES} bytes"
            ));
        }
        match writer
            .put_text_file(
                &principal.name,
                &repo,
                "rules/agents.md",
                &p.text,
                &msg(&p.message, "rules: update agents.md".into()),
            )
            .await
        {
            Ok(created) => {
                self.config_changed(&repo);
                self.vault
                    .audit_action(&principal.name, "rules-set", "rules/agents.md");
                json!({"ok": true, "path": "rules/agents.md", "created": created}).to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Replace one host's note (hosts/<host>.md) with a new complete text. Admins, or the token bound to that host for its own note."
    )]
    pub(crate) async fn host_note_set(
        &self,
        Parameters(p): Parameters<HostNoteSetParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let (repo, writer, principal) = match self.config_writer(&parts) {
            Ok(x) => x,
            Err(e) => return error_json(&e),
        };
        let host = p.host.trim().to_string();
        if host.is_empty() || !valid_host_name(&host) {
            return error_json("host: use letters, digits, '.', '_' or '-'");
        }
        if let Err(e) = may_write_host_note(&principal, &host) {
            return error_json(&e);
        }
        if p.text.trim().is_empty() || p.text.len() > MAX_NOTE_BYTES {
            return error_json(&format!(
                "the note must be non-empty and at most {MAX_NOTE_BYTES} bytes"
            ));
        }
        let path = format!("hosts/{host}.md");
        match writer
            .put_text_file(
                &principal.name,
                &repo,
                &path,
                &p.text,
                &msg(&p.message, format!("host: update {host}")),
            )
            .await
        {
            Ok(created) => {
                self.config_changed(&repo);
                self.vault
                    .audit_action(&principal.name, "host-note-set", &host);
                json!({"ok": true, "path": path, "created": created}).to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Create or replace a skill's instructions (SKILL.md). The description must start with \"Use when\" because it is the trigger shown in the index. A skill you write is private to you; an admin can set the audience (empty = everyone) and publish shared skills. Reference files are added with skill_file_put."
    )]
    pub(crate) async fn skill_put(
        &self,
        Parameters(p): Parameters<SkillPutParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let (repo, writer, principal) = match self.config_writer(&parts) {
            Ok(x) => x,
            Err(e) => return error_json(&e),
        };
        let name = p.name.trim().to_string();
        if !valid_skill_name(&name) {
            return error_json("name: lowercase letters, digits, '-' or '_' (at most 64)");
        }
        let description = match clean_description(&p.description) {
            Ok(d) => d,
            Err(e) => return error_json(&e),
        };
        if p.body.trim().is_empty() || p.body.len() > MAX_SKILL_BODY_BYTES {
            return error_json(&format!(
                "the body must be non-empty and at most {MAX_SKILL_BODY_BYTES} bytes"
            ));
        }
        let hosts = match parse_party_list("hosts", p.hosts.as_deref().unwrap_or(&[])) {
            Ok(h) => h,
            Err(e) => return error_json(&e),
        };
        let stored = match self.stored_skill(writer, &repo, &name).await {
            Ok(s) => s,
            Err(e) => return error_json(&e),
        };
        // A non-admin's skill is always its own; an admin chooses (empty = everyone).
        let audience = if principal.admin {
            match parse_party_list("audience", p.audience.as_deref().unwrap_or(&[])) {
                Ok(a) => a.into_iter().filter(|a| a != "*").collect::<Vec<_>>(),
                Err(e) => return error_json(&e),
            }
        } else {
            match p.audience.as_deref() {
                None => vec![principal.name.clone()],
                Some(a) if a.len() == 1 && a[0] == principal.name => vec![principal.name.clone()],
                Some(_) => return error_json(
                    "a skill you write is private to you; only an admin may set another audience",
                ),
            }
        };
        if let Err(e) = may_write_skill(
            &principal,
            stored.as_ref().map(|(a, _)| a.as_slice()),
            &audience,
        ) {
            return error_json(&e);
        }
        let text = render_skill_md(
            &name,
            &description,
            &audience,
            &hosts,
            p.origin.as_deref().unwrap_or("").trim(),
            "",
            &p.body,
        );
        let path = format!("skills/{name}/SKILL.md");
        let verb = if stored.is_some() { "update" } else { "add" };
        match writer
            .put_text_file(
                &principal.name,
                &repo,
                &path,
                &text,
                &msg(&p.message, format!("skill: {verb} {name}")),
            )
            .await
        {
            Ok(created) => {
                self.config_changed(&repo);
                self.vault.audit_action(&principal.name, "skill-put", &name);
                json!({"ok": true, "path": path, "created": created,
                       "audience": if audience.is_empty() { json!("everyone") } else { json!(audience) }})
                .to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Create or replace one reference file of an existing skill (for example references/api.md), as text. Same permission as skill_put: your own private skill, or any skill for an admin."
    )]
    pub(crate) async fn skill_file_put(
        &self,
        Parameters(p): Parameters<SkillFilePutParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let (repo, writer, principal) = match self.config_writer(&parts) {
            Ok(x) => x,
            Err(e) => return error_json(&e),
        };
        let name = p.name.trim().to_string();
        let rel = p.path.trim().trim_start_matches("./").to_string();
        if !valid_skill_name(&name) || !valid_skill_path(&rel) {
            return error_json(
                "name or path is not valid (a path is relative, has no '..' and is not SKILL.md)",
            );
        }
        if p.content.len() > MAX_FILE_BYTES || p.content.contains('\0') {
            return error_json(&format!(
                "a reference file is text of at most {MAX_FILE_BYTES} bytes"
            ));
        }
        let stored = match self.stored_skill(writer, &repo, &name).await {
            Ok(Some(s)) => s,
            Ok(None) => return error_json("no such skill: create it with skill_put first"),
            Err(e) => return error_json(&e),
        };
        if let Err(e) = may_write_skill(&principal, Some(&stored.0), &stored.0) {
            return error_json(&e);
        }
        if let Ok((cfg, _)) = self.agent_config().await {
            if let Some(s) = cfg.skills.get(&name) {
                if s.files.len() >= MAX_SKILL_FILES && !s.files.iter().any(|f| f.path == rel) {
                    return error_json(&format!("a skill has at most {MAX_SKILL_FILES} files"));
                }
            }
        }
        let path = format!("skills/{name}/{rel}");
        match writer
            .put_text_file(
                &principal.name,
                &repo,
                &path,
                &p.content,
                &msg(&p.message, format!("skill: update {name}/{rel}")),
            )
            .await
        {
            Ok(created) => {
                self.config_changed(&repo);
                self.vault.audit_action(
                    &principal.name,
                    "skill-file-put",
                    &format!("{name}/{rel}"),
                );
                json!({"ok": true, "path": path, "created": created}).to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Archive a skill: it stays in git with its history but is no longer listed or loadable. Same permission as skill_put. Bring it back with skill_put."
    )]
    pub(crate) async fn skill_archive(
        &self,
        Parameters(p): Parameters<SkillArchiveParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let (repo, writer, principal) = match self.config_writer(&parts) {
            Ok(x) => x,
            Err(e) => return error_json(&e),
        };
        let name = p.name.trim().to_string();
        if !valid_skill_name(&name) {
            return error_json("name: lowercase letters, digits, '-' or '_'");
        }
        let reason = p.reason.split_whitespace().collect::<Vec<_>>().join(" ");
        if reason.is_empty() {
            return error_json("say why it is archived (reason)");
        }
        let path = format!("skills/{name}/SKILL.md");
        let Some(current) = (match writer.read_text_file(&repo, &path).await {
            Ok(c) => c,
            Err(e) => return error_json(&format!("{e:#}")),
        }) else {
            return error_json("no such skill");
        };
        let (meta, body) = parse_frontmatter(&current);
        let list = |k: &str| -> Vec<String> {
            meta.get(k)
                .map(|v| {
                    v.trim()
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .split([',', ';'])
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let audience = list("audience");
        if let Err(e) = may_write_skill(&principal, Some(&audience), &audience) {
            return error_json(&e);
        }
        let text = render_skill_md(
            &name,
            meta.get("description").map(String::as_str).unwrap_or(""),
            &audience,
            &list("hosts"),
            meta.get("origin").map(String::as_str).unwrap_or(""),
            &reason,
            &body,
        );
        match writer
            .put_text_file(
                &principal.name,
                &repo,
                &path,
                &text,
                &format!("skill: archive {name}"),
            )
            .await
        {
            Ok(_) => {
                self.config_changed(&repo);
                self.vault
                    .audit_action(&principal.name, "skill-archive", &name);
                json!({"ok": true, "archived": name}).to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agentcfg::{config_from_files, parse_frontmatter};
    use crate::dist::{DistFile, Snapshot};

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
    fn descriptions_must_be_triggers() {
        assert_eq!(
            clean_description("  Use when   the   backups\nneed a look.  ").unwrap(),
            "Use when the backups need a look."
        );
        assert!(clean_description("Backups.").is_err(), "too short");
        assert!(
            clean_description("This skill explains the backup farm in detail.").is_err(),
            "not a trigger"
        );
        assert!(
            clean_description(&format!("Use when {}", "x".repeat(400))).is_err(),
            "too long"
        );
    }

    #[test]
    fn a_rendered_skill_reads_back_the_same() {
        let desc = "Use when you meet a \"quoted\" word and a back\\slash.";
        let text = render_skill_md(
            "demo-skill",
            desc,
            &["alice".into(), "alice-agent".into()],
            &["laptop".into()],
            "external",
            "",
            "# Demo\n\nstep 1\n",
        );
        let snap = Snapshot {
            files: vec![DistFile {
                path: "skills/demo-skill/SKILL.md".into(),
                mode: "0644",
                size: text.len() as u64,
                sha256: String::new(),
                data: text.clone().into_bytes(),
            }],
            skipped: vec![],
            revision: "r".into(),
        };
        let cfg = config_from_files(&snap);
        let s = &cfg.skills["demo-skill"];
        assert_eq!(s.description, desc);
        assert_eq!(s.audience, ["alice", "alice-agent"]);
        assert_eq!(s.hosts, ["laptop"]);
        assert_eq!(s.origin, "external");
        assert_eq!(s.body, "# Demo\n\nstep 1\n");
        // archived skills are left out of the index but kept in the file
        let archived = render_skill_md("demo-skill", desc, &[], &[], "", "replaced by x", "body");
        let (meta, _) = parse_frontmatter(&archived);
        assert_eq!(meta["archived"], "replaced by x");
        let snap2 = Snapshot {
            files: vec![DistFile {
                path: "skills/demo-skill/SKILL.md".into(),
                mode: "0644",
                size: archived.len() as u64,
                sha256: String::new(),
                data: archived.into_bytes(),
            }],
            skipped: vec![],
            revision: "r".into(),
        };
        let cfg2 = config_from_files(&snap2);
        assert!(cfg2.skills.is_empty() && cfg2.archived == ["demo-skill"]);
    }

    #[test]
    fn who_may_write_which_skill() {
        let admin = who("root", true, "");
        let agent = who("agent-a", false, "");
        let own: Vec<String> = vec!["agent-a".into()];
        let shared: Vec<String> = vec![];
        let other: Vec<String> = vec!["agent-b".into()];
        assert!(may_write_skill(&admin, Some(&shared), &shared).is_ok());
        assert!(may_write_skill(&admin, None, &other).is_ok());
        assert!(
            may_write_skill(&agent, None, &own).is_ok(),
            "a new private skill"
        );
        assert!(
            may_write_skill(&agent, Some(&own), &own).is_ok(),
            "its own, again"
        );
        assert!(
            may_write_skill(&agent, None, &shared).is_err(),
            "cannot publish"
        );
        assert!(
            may_write_skill(&agent, None, &other).is_err(),
            "cannot write for someone else"
        );
        assert!(
            may_write_skill(&agent, Some(&shared), &own).is_err(),
            "cannot take over a shared skill"
        );
        assert!(
            may_write_skill(&agent, Some(&other), &own).is_err(),
            "cannot take over someone else's"
        );
        assert!(
            may_write_skill(&agent, Some(&["agent-a".into(), "agent-b".into()]), &own).is_err(),
            "a skill shared with others is not purely its own"
        );
    }

    #[test]
    fn who_may_write_which_note() {
        assert!(may_write_host_note(&who("root", true, ""), "laptop").is_ok());
        assert!(may_write_host_note(&who("h", false, "laptop"), "laptop").is_ok());
        assert!(may_write_host_note(&who("h", false, "laptop"), "server")
            .unwrap_err()
            .contains("bound to host laptop"));
        assert!(may_write_host_note(&who("h", false, ""), "laptop").is_err());
    }

    #[test]
    fn paths_and_names_are_checked() {
        assert!(valid_skill_path("references/api.md") && valid_skill_path("a.txt"));
        for bad in [
            "", "SKILL.md", "/abs", "../x", "a/../b", "a//b", "a\\b", "./x",
        ] {
            assert!(!valid_skill_path(bad), "{bad}");
        }
        assert!(
            valid_skill_name("backup-health") && !valid_skill_name("Bad") && !valid_skill_name("")
        );
        assert!(
            valid_party("alice") && valid_party("*") && !valid_party("a b") && !valid_party("")
        );
        assert_eq!(
            parse_party_list("x", &["a".into(), "a".into(), "b".into()]).unwrap(),
            ["a", "b"]
        );
        assert!(parse_party_list("x", &["a b".into()]).is_err());
    }
}
