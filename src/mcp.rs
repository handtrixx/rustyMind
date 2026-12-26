//! MCP tool surface: read tools , the kb write point,
//! and the per-user vault.
//!
//! Every tool resolves the caller's principal from the task-local set by the auth
//! middleware and FAILS CLOSED without one. Read scope (collections) and write scope
//! (repos) are enforced per principal here; the vault enforces its own namespace ACLs.

use crate::cleanup::Cleanup;
use crate::config::Config;
use crate::git::Git;
use crate::git_export::GitExport;
use crate::identity::Registry;
use crate::identity::{doc_repo, scoped_collection, scoped_repos, Principal};
use crate::indexer::Indexer;
use crate::kbmirror::{KbMirror, KbMirrorConfig};
use crate::memory_kb::KbWriter;
use crate::mirror::VaultwardenMirror;
use crate::modules::{self, Module};
use crate::scan::scan_text;
use crate::search::Searcher;
use crate::source::KbSource;
use crate::store::Store;
use crate::vault::{EntryFilter, EntryMeta, Vault};
use crate::write::Writer;
use axum::http::request::Parts;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::Extension as McpExtension;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResponse, ErrorData, ListToolsResult, PaginatedRequestParams};
use rmcp::service::RequestContext;
use rmcp::{tool, tool_handler, tool_router, RoleServer, ServerHandler};
use serde_json::json;
use std::sync::Arc;

#[derive(Clone)]
pub struct RustyMind {
    pub store: Store,
    pub git: KbSource,
    pub git_adapter: crate::git::Git,
    pub searcher: Searcher,
    pub indexer: Arc<Indexer>,
    pub writer: Option<Writer>,
    pub kb_writer: Option<KbWriter>,
    pub vault: Arc<Vault>,
    pub mirror: Arc<VaultwardenMirror>,
    pub kbmirror: Arc<KbMirror>,
    pub registry: Arc<Registry>,
    /// The parsed agent-config repository (see `agentcfg.rs`).
    pub agentcfg: Arc<crate::agentcfg::AgentConfigCache>,
    pub cfg: Config,
    /// The runtime settings (edited through the admin tools).
    pub settings: Arc<crate::settings::Settings>,
    /// The endpoint this instance serves: `None` = every enabled module (`/mcp`),
    /// `Some(m)` = only that module (`/mcp/<module>`).
    pub scope: Option<Module>,
    /// All tools, built once (the admin module merged in).
    pub router: Arc<ToolRouter<RustyMind>>,
}

// --- parameter structs (schemas derive from these) ---

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SemanticSearchParams {
    /// Natural-language question or topic.
    pub query: String,
    /// Optional exact collection name to restrict the search (e.g. "acme/kb-main").
    /// Non-admin users with a read scope are constrained to it (enforced server-side).
    #[serde(default)]
    pub collection: Option<String>,
    /// Number of documents (1-20, default 5).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Also return superseded pages (default false - they are history, not facts).
    #[serde(default)]
    pub include_archived: Option<bool>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct ListMemoriesParams {
    /// low | medium | high (default) | critical.
    #[serde(default)]
    pub min_importance: Option<String>,
    /// Optional exact tag to filter on.
    #[serde(default)]
    pub tag: Option<String>,
    /// Also list superseded pages (default false).
    #[serde(default)]
    pub include_archived: Option<bool>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbReadPageParams {
    /// The `id` of a search hit (git:<repo>:kb/<file>.md).
    pub doc_id: String,
    /// Optional heading text to return just that part of a long runbook; a wrong name
    /// answers with the page's headings so you can pick one.
    #[serde(default)]
    pub section: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbBrowseParams {
    /// Repo to list, e.g. "acme/kb-main"; empty = every repo in your read scope.
    #[serde(default)]
    pub collection: Option<String>,
    /// Optional folder inside the kb, e.g. "kb/integrations".
    #[serde(default)]
    pub prefix: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbNewParams {
    /// Lowercase slug id (a-z0-9-), becomes kb/<id>.md.
    pub id: String,
    /// Page title.
    pub title: String,
    /// Page body markdown (front matter and header bullets are generated).
    pub body: String,
    /// low | medium (default) | high | critical.
    #[serde(default)]
    pub importance: Option<String>,
    /// Comma separated tags.
    #[serde(default)]
    pub tags: Option<String>,
    /// One-line summary for list_memories.
    #[serde(default)]
    pub summary: Option<String>,
    /// Origin of the fact: user | agent-run | external:<url> (default agent-run).
    #[serde(default)]
    pub origin: Option<String>,
    /// Target repository. Optional when you can write to exactly one repository of this server.
    #[serde(default)]
    pub repo: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbUpdateParams {
    /// Page id (the kb-id slug).
    pub id: String,
    /// New title.
    #[serde(default)]
    pub title: Option<String>,
    /// New importance.
    #[serde(default)]
    pub importance: Option<String>,
    /// New comma separated tags (replaces).
    #[serde(default)]
    pub tags: Option<String>,
    /// New one-line summary.
    #[serde(default)]
    pub summary: Option<String>,
    /// New origin.
    #[serde(default)]
    pub origin: Option<String>,
    /// Mark this page superseded by <id>.
    #[serde(default)]
    pub superseded_by: Option<String>,
    /// New body (replaces, or appends when append=true).
    #[serde(default)]
    pub body: Option<String>,
    /// Append the body instead of replacing it.
    #[serde(default)]
    pub append: Option<bool>,
    /// Repository of the page. Optional when you can write to exactly one repository.
    #[serde(default)]
    pub repo: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbArchiveParams {
    /// Page id to archive (title gets ARCHIVE: prefix, archive tag added).
    pub id: String,
    /// Optional id of the page that supersedes this one.
    #[serde(default)]
    pub superseded_by: Option<String>,
    /// Repository of the page. Optional when you can write to exactly one repository.
    #[serde(default)]
    pub repo: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbGrepParams {
    /// Regular expression (Rust regex syntax), matched per line.
    pub pattern: String,
    /// Restrict to one repository (must be in your read scope).
    #[serde(default)]
    pub collection: Option<String>,
    /// Match case-insensitively (default false).
    #[serde(default)]
    pub ignore_case: Option<bool>,
    /// Maximum matches returned (default 50, at most 200).
    #[serde(default)]
    pub max_matches: Option<usize>,
    /// Include archived/superseded pages (default false).
    #[serde(default)]
    pub include_archived: Option<bool>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbScanParams {
    /// Text to scan for secret-shaped values (findings report line numbers only).
    pub text: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultPutParams {
    /// Namespace; default = your own user namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Entry key (e.g. "gitea/token").
    pub key: String,
    /// Secret value (stored encrypted; never logged).
    pub value: String,
    /// Keep this entry OUT of the Vaultwarden mirror (default false). Mirroring
    /// puts the plaintext into Vaultwarden - opt out for anything that should
    /// not live there.
    #[serde(default)]
    pub no_mirror: bool,
    /// Descriptors: kind ("text"|"file"; a file's value is base64), tags, status
    /// ("active"|"retired"), consumers, note, file_name, file_mode. Stored in
    /// PLAINTEXT - never put a secret in there. Omitted = keep the existing ones.
    #[serde(default)]
    pub meta: Option<EntryMeta>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultGetParams {
    /// Namespace; default = your own user namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Entry key.
    pub key: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultListParams {
    /// Namespace; default = your own user namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Only entries carrying this tag.
    #[serde(default)]
    pub tag: Option<String>,
    /// Only keys starting with this prefix.
    #[serde(default)]
    pub prefix: Option<String>,
    /// Include entries with status "retired" (default: hidden).
    #[serde(default)]
    pub include_retired: bool,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultHistoryParams {
    /// Namespace; default = your own user namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    pub key: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultRestoreParams {
    /// Namespace; default = your own user namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    pub key: String,
    /// A previous version number from vault_history.
    pub version: i64,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultRewrapParams {
    /// Registry user whose token is being rotated.
    pub user: String,
    /// "stage" (wrap their keys for new_token), "commit" (promote after the
    /// users.json swap) or "abort" (drop the staged copies).
    pub action: String,
    /// The new token (stage only). Treat like any secret.
    #[serde(default)]
    pub new_token: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultDeleteParams {
    /// Namespace; default = your own user namespace.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Entry key.
    pub key: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultGrantParams {
    /// Namespace to grant access to (admin only).
    pub namespace: String,
    /// User name from the registry to grant (admin only).
    pub user: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultRevokeParams {
    /// Namespace (admin or the namespace owner).
    pub namespace: String,
    /// User whose access is revoked.
    pub user: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct VaultMirrorParams {
    /// Only read and report; write nothing to Vaultwarden.
    #[serde(default)]
    pub dry_run: Option<bool>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct KbMirrorParams {
    /// Only fetch and report what `git push --dry-run` would do; push nothing.
    #[serde(default)]
    pub dry_run: Option<bool>,
    /// Mirror just this repo (e.g. "acme/kb-main"); default = all configured.
    #[serde(default)]
    pub repo: Option<String>,
    /// Operation: export (default) or import (memory backend only).
    #[serde(default)]
    pub operation: Option<String>,
    /// Replace conflicting pages during import (default false).
    #[serde(default)]
    pub replace: Option<bool>,
}

#[tool_router]
impl RustyMind {
    #[tool(
        description = "Search the knowledge base by meaning, restricted to your read scope. Returns the best matching documents with a snippet. Archived/superseded pages are hidden unless include_archived."
    )]
    async fn semantic_search(
        &self,
        Parameters(p): Parameters<SemanticSearchParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let coll = match scoped_collection(&principal, p.collection.as_deref()) {
            Ok(c) => c,
            Err(e) => return error_json(&e),
        };
        let (results, hidden) = match self
            .searcher
            .search(
                &p.query,
                &coll,
                p.limit.unwrap_or(5),
                p.include_archived.unwrap_or(false),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return error_json(&format!("{e:#}")),
        };
        let mut out = json!({"query": p.query, "results": results});
        if hidden > 0 {
            out["archived_hidden"] = json!(hidden);
        }
        serde_json::to_string_pretty(&out).unwrap_or_else(|_| error_json("serialize"))
    }

    #[tool(
        description = "List knowledge-base memories (documents with a kb-id header) by importance, most important first, filtered to your read scope. Use this at the start of infrastructure work."
    )]
    async fn list_memories(
        &self,
        Parameters(p): Parameters<ListMemoriesParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        match self
            .store
            .list_memories(
                p.min_importance.as_deref().unwrap_or("high"),
                p.tag.as_deref().unwrap_or(""),
                p.include_archived.unwrap_or(false),
            )
            .await
        {
            Ok(items) => {
                let items: Vec<_> = items
                    .into_iter()
                    .filter(|item| principal.can_read(item["collection"].as_str().unwrap_or("")))
                    .collect();
                serde_json::to_string_pretty(&json!({"count": items.len(), "memories": items}))
                    .unwrap_or_else(|_| error_json("serialize"))
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Read one knowledge-base page in full, or a single section of it (repo must be in your read scope). Prefer this over fetching the whole page when you only need one part."
    )]
    async fn kb_read_page(
        &self,
        Parameters(p): Parameters<KbReadPageParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        match doc_repo(&p.doc_id) {
            Some(repo) if principal.can_read(repo) => {}
            Some(repo) => return error_json(&format!("repo {repo} is not in your read scope")),
            None => return error_json("only git pages are read through this server"),
        }
        match self
            .git
            .get_page(&p.doc_id, p.section.as_deref().unwrap_or(""))
            .await
        {
            Ok(text) => text,
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "List knowledge-base pages (path, title) within your read scope, to navigate instead of guessing search terms."
    )]
    async fn kb_browse(
        &self,
        Parameters(p): Parameters<KbBrowseParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let repos = scoped_repos(&principal, &self.cfg.git_repos);
        let wanted: Vec<String> = match p.collection.as_deref() {
            Some(c) if !c.trim().is_empty() => {
                let c = c.trim().to_string();
                if !repos.contains(&c) {
                    return error_json(&format!("collection {c:?} is not in your read scope"));
                }
                vec![c]
            }
            _ => repos,
        };
        let wanted_prefix = p
            .prefix
            .as_deref()
            .unwrap_or(&self.cfg.git_prefix)
            .trim_matches('/')
            .to_string();
        let base_prefix = self.cfg.git_prefix.trim_matches('/').to_string();
        let mut out = Vec::new();
        for repo in &wanted {
            match self.git.repo_docs(repo).await {
                Ok(docs) => {
                    for doc in &docs {
                        let path = doc.id.split(':').nth(2).unwrap_or("").to_string();
                        if path.starts_with(&wanted_prefix)
                            || path.starts_with(&format!("{base_prefix}/{wanted_prefix}"))
                        {
                            out.push(json!({"collection": repo, "id": doc.id, "path": path, "title": doc.title}));
                        }
                    }
                }
                Err(e) => return error_json(&format!("{repo}: {e:#}")),
            }
        }
        out.sort_by_key(|v| v["path"].as_str().unwrap_or("").to_string());
        serde_json::to_string_pretty(&json!({"count": out.len(), "pages": out}))
            .unwrap_or_else(|_| error_json("serialize"))
    }

    #[tool(
        description = "Index health: sync counters and last sync time (chunk count and per-collection detail for admins)."
    )]
    async fn semantic_status(&self, McpExtension(parts): McpExtension<Parts>) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let mut status = self.indexer.status_snapshot();
        if let Some(obj) = status.as_object_mut() {
            if principal.admin {
                obj.insert(
                    "chunks".to_string(),
                    json!(self.store.index_num_docs().await.unwrap_or(0)),
                );
                // Which registry entries are in use: last seen,
                // request count, last client address/agent; entries that never
                // authenticated since tracking started are listed separately.
                let activity = self.vault.client_activity();
                let seen: std::collections::HashSet<&str> =
                    activity.iter().map(|a| a.0.as_str()).collect();
                let never: Vec<String> = self
                    .vault
                    .registry_names()
                    .await
                    .into_iter()
                    .filter(|n| !seen.contains(n.as_str()))
                    .collect();
                obj.insert(
                    "clients".to_string(),
                    json!(activity
                        .iter()
                        .map(|(name, first, last, n, ip, agent)| json!({
                            "name": name, "first_seen": first, "last_seen": last,
                            "requests": n, "last_ip": ip, "last_agent": agent
                        }))
                        .collect::<Vec<_>>()),
                );
                obj.insert("clients_never_seen".to_string(), json!(never));
            } else {
                // Global counters are mild metadata; keep only sync health for scoped users.
                obj.retain(|k, _| k == "last_sync" || k == "last_error");
            }
        }
        serde_json::to_string_pretty(&status).unwrap_or_else(|_| error_json("serialize"))
    }

    #[tool(
        description = "Search the knowledge base for an exact pattern: a regular expression matched line by line over the pages of the last sync, within your read scope. Use it for identifiers, error strings and commands where meaning-based search is too fuzzy. Archived/superseded pages are hidden unless include_archived."
    )]
    async fn kb_grep(
        &self,
        Parameters(p): Parameters<KbGrepParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let coll = match scoped_collection(&principal, p.collection.as_deref()) {
            Ok(c) => c,
            Err(e) => return error_json(&e),
        };
        let include_archived = p.include_archived.unwrap_or(false);
        let pages = self.indexer.pages();
        let allow = |page: &crate::indexer::PageText| {
            if !coll.is_empty() && page.coll != coll {
                return false;
            }
            if !principal.can_read(&page.coll) {
                return false;
            }
            if include_archived {
                return true;
            }
            let head: String = page.text.chars().take(1500).collect();
            let mut fields = crate::header::to_index_fields(&crate::header::header_fields(&head));
            fields.insert("title".to_string(), page.title.clone());
            !crate::store::is_archived(&fields)
        };
        match crate::indexer::grep_pages(
            &pages,
            &p.pattern,
            p.ignore_case.unwrap_or(false),
            p.max_matches.unwrap_or(50).clamp(1, 200),
            &allow,
        ) {
            Ok((hits, truncated)) => json!({
                "matches": hits.iter().map(|h| json!({
                    "id": h.id, "title": h.title, "line": h.line, "text": h.text})).collect::<Vec<_>>(),
                "truncated": truncated,
                "pages_searched": pages.len(),
            })
            .to_string(),
            Err(e) => error_json(&e),
        }
    }

    #[tool(
        description = "Create a knowledge-base page (single write point; requires write scope for the target repo; secret-scanned before commit; refuses when the id exists)."
    )]
    async fn kb_new(
        &self,
        Parameters(p): Parameters<KbNewParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let Some(writer) = &self.kb_writer else {
            return error_json("writes are disabled on this instance");
        };
        let repo = match resolve_write_repo(&self.cfg.write_repos(), &principal, p.repo.as_deref())
        {
            Ok(r) => r,
            Err(e) => return error_json(&e),
        };
        match writer
            .kb_new(
                &principal.name,
                &repo,
                &p.id,
                &p.title,
                &p.body,
                p.importance.as_deref().unwrap_or("medium"),
                p.tags.as_deref().unwrap_or(""),
                p.summary.as_deref().unwrap_or(""),
                p.origin.as_deref().unwrap_or("agent-run"),
            )
            .await
        {
            Ok(v) => {
                self.vault
                    .audit_kb(&principal.name, "kb_new", &format!("{repo}:{}", p.id));
                v.to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Update a knowledge-base page: fields and/or body (replace or append). Requires write scope; secret-scanned before commit."
    )]
    async fn kb_update(
        &self,
        Parameters(p): Parameters<KbUpdateParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let Some(writer) = &self.kb_writer else {
            return error_json("writes are disabled on this instance");
        };
        let repo = match resolve_write_repo(&self.cfg.write_repos(), &principal, p.repo.as_deref())
        {
            Ok(r) => r,
            Err(e) => return error_json(&e),
        };
        match writer
            .kb_update(
                &principal.name,
                &repo,
                &p.id,
                p.title.as_deref(),
                p.importance.as_deref(),
                p.tags.as_deref(),
                p.summary.as_deref(),
                p.origin.as_deref(),
                p.superseded_by.as_deref(),
                p.body.as_deref(),
                p.append.unwrap_or(false),
            )
            .await
        {
            Ok(v) => {
                self.vault
                    .audit_kb(&principal.name, "kb_update", &format!("{repo}:{}", p.id));
                v.to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Archive a knowledge-base page (ARCHIVE: title prefix + archive tag + optional superseded-by). Archive, never delete. Requires write scope."
    )]
    async fn kb_archive(
        &self,
        Parameters(p): Parameters<KbArchiveParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let Some(writer) = &self.kb_writer else {
            return error_json("writes are disabled on this instance");
        };
        let repo = match resolve_write_repo(&self.cfg.write_repos(), &principal, p.repo.as_deref())
        {
            Ok(r) => r,
            Err(e) => return error_json(&e),
        };
        match writer
            .kb_archive(&principal.name, &repo, &p.id, p.superseded_by.as_deref())
            .await
        {
            Ok(v) => {
                self.vault
                    .audit_kb(&principal.name, "kb_archive", &format!("{repo}:{}", p.id));
                v.to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Scan text for secret-shaped values before writing it anywhere. Findings report line numbers and reasons only, never the line content."
    )]
    async fn kb_scan(
        &self,
        Parameters(p): Parameters<KbScanParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        if principal_of(&parts).is_err() {
            return error_json("unauthenticated: no principal for this request");
        }
        let findings = scan_text(&p.text);
        serde_json::to_string_pretty(&json!({
            "findings": findings.len(),
            "locations": findings.iter().map(|(n, why)| json!({"line": n, "reason": why})).collect::<Vec<_>>(),
        }))
        .unwrap_or_else(|_| error_json("serialize"))
    }

    #[tool(
        description = "Deterministic cleanup report: kb pages stale by their updated: stamp, within your read scope. Read-only; archive candidates should go through kb_archive, never delete."
    )]
    async fn kb_cleanup_report(&self, McpExtension(parts): McpExtension<Parts>) -> String {
        if principal_of(&parts).is_err() {
            return error_json("unauthenticated: no principal for this request");
        }
        let cleanup = Cleanup::new(self.git.clone(), self.cfg.clone());
        match cleanup.report().await {
            Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| error_json("serialize")),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    // --- vault ---

    #[tool(
        description = "Store a secret in your encrypted vault namespace (ChaCha20-Poly1305 envelope; values are never logged). Default namespace = your own user name."
    )]
    async fn vault_put(
        &self,
        Parameters(p): Parameters<VaultPutParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let namespace = p.namespace.unwrap_or_else(|| principal.name.clone());
        match self
            .vault
            .put_with_meta(
                &principal,
                &namespace,
                &p.key,
                &p.value,
                p.no_mirror,
                p.meta,
            )
            .await
        {
            Ok(version) => {
                json!({"ok": true, "namespace": namespace, "key": p.key, "no_mirror": p.no_mirror, "version": version})
                    .to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(description = "Read a secret from the vault (your namespace or one granted to you).")]
    async fn vault_get(
        &self,
        Parameters(p): Parameters<VaultGetParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let namespace = p.namespace.unwrap_or_else(|| principal.name.clone());
        match self.vault.get_full(&principal, &namespace, &p.key).await {
            Ok(Some(e)) => json!({
                "namespace": namespace, "key": p.key, "value": e.value,
                "version": e.version, "meta": e.meta, "fp": e.fp
            })
            .to_string(),
            Ok(None) => error_json(&format!("no entry {namespace}/{}/{}", namespace, p.key)),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "List vault entries (key, no_mirror flag, updated stamp - never values) in a namespace you can access."
    )]
    async fn vault_list(
        &self,
        Parameters(p): Parameters<VaultListParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let namespace = p.namespace.unwrap_or_else(|| principal.name.clone());
        let filter = EntryFilter {
            namespaces: None,
            tag: p.tag.clone().filter(|t| !t.is_empty()),
            prefix: p.prefix.clone().filter(|t| !t.is_empty()),
            include_retired: p.include_retired,
        };
        match self
            .vault
            .list_detailed(&principal, &namespace, &filter)
            .await
        {
            Ok(entries) => json!({
                "namespace": namespace,
                "entries": entries.iter().map(|e| json!({
                    "key": e.key, "no_mirror": e.no_mirror, "updated": e.updated,
                    "updated_by": e.updated_by, "version": e.version, "meta": e.meta
                })).collect::<Vec<_>>()
            })
            .to_string(),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(description = "Delete a vault entry.")]
    async fn vault_delete(
        &self,
        Parameters(p): Parameters<VaultDeleteParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let namespace = p.namespace.unwrap_or_else(|| principal.name.clone());
        match self.vault.delete(&principal, &namespace, &p.key).await {
            Ok(deleted) => json!({"ok": true, "deleted": deleted}).to_string(),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Versions of a vault entry, newest first (version, who/when, state current|previous|deleted, value fingerprint, meta - never values). The last 10 previous versions are kept."
    )]
    async fn vault_history(
        &self,
        Parameters(p): Parameters<VaultHistoryParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let namespace = p.namespace.unwrap_or_else(|| principal.name.clone());
        match self.vault.history(&principal, &namespace, &p.key).await {
            Ok(items) => json!({
                "namespace": namespace, "key": p.key,
                "versions": items.iter().map(|h| json!({
                    "version": h.version, "saved": h.saved, "saved_by": h.saved_by,
                    "state": h.state, "fp": h.fp, "meta": h.meta
                })).collect::<Vec<_>>()
            })
            .to_string(),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Make a previous version of a vault entry (or a deleted entry's last state) current again, as a NEW version. History is never rewritten."
    )]
    async fn vault_restore(
        &self,
        Parameters(p): Parameters<VaultRestoreParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let namespace = p.namespace.unwrap_or_else(|| principal.name.clone());
        match self
            .vault
            .restore(&principal, &namespace, &p.key, p.version)
            .await
        {
            Ok(version) => {
                json!({"ok": true, "namespace": namespace, "key": p.key, "restored": p.version, "version": version}).to_string()
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Token rotation (admin only): stage re-wraps every namespace key a user holds for their NEW token, commit promotes the staged copies once users.json carries the new token, abort drops them. Never lock-out: the staged copy works as a read-only fallback in between."
    )]
    async fn vault_rewrap(
        &self,
        Parameters(p): Parameters<VaultRewrapParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if !principal.admin {
            return error_json("requires admin");
        }
        let out = match p.action.as_str() {
            "stage" => match p.new_token.as_deref() {
                Some(t) => self
                    .vault
                    .rewrap_stage(&principal, &p.user, t)
                    .await
                    .map(|r| json!({"namespaces": r.namespaces, "failed": r.failed})),
                None => return error_json("stage needs new_token"),
            },
            "commit" => self
                .vault
                .rewrap_commit(&principal, &p.user)
                .await
                .map(|r| json!({"namespaces": r.namespaces, "failed": r.failed})),
            "abort" => self
                .vault
                .rewrap_abort(&principal, &p.user)
                .await
                .map(|n| json!({"dropped": n})),
            other => return error_json(&format!("unknown action {other:?} (stage|commit|abort)")),
        };
        match out {
            Ok(v) => v.to_string(),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Grant a user access to a vault namespace (admin only; wraps the namespace data key for their token)."
    )]
    async fn vault_grant(
        &self,
        Parameters(p): Parameters<VaultGrantParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        match self.vault.grant(&principal, &p.namespace, &p.user).await {
            Ok(()) => json!({"ok": true, "namespace": p.namespace, "granted": p.user}).to_string(),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(description = "Revoke a user's access to a vault namespace (admin or namespace owner).")]
    async fn vault_revoke(
        &self,
        Parameters(p): Parameters<VaultRevokeParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        match self.vault.revoke(&principal, &p.namespace, &p.user).await {
            Ok(existed) => json!({"ok": true, "revoked": existed}).to_string(),
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    // --- mirrors (admin-triggered on-demand runs; the interval tasks run them too) ---

    #[tool(
        description = "Run the Vaultwarden mirror now (admin only; one way vault -> Vaultwarden org). dry_run=true only reads and reports. Entries with no_mirror are never mirrored; deleted entries go to the vault trash. One login per run - do not call frequently."
    )]
    async fn vault_mirror(
        &self,
        Parameters(p): Parameters<VaultMirrorParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if !principal.admin {
            return error_json("mirror runs require admin");
        }
        let dry_run = p.dry_run.unwrap_or(self.cfg.mirror_dry_run);
        match self.mirror.run(dry_run).await {
            Ok(summary) => {
                serde_json::to_string_pretty(&summary).unwrap_or_else(|_| error_json("serialize"))
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }

    #[tool(
        description = "Run the kb mirror/export/import now (admin only). Git backend mirrors Gitea to a dedicated remote with push --mirror. Memory backend exports plaintext Markdown or transactionally imports Gitea Markdown. dry_run=true is export-only; import replace=true overwrites conflicts."
    )]
    async fn kb_mirror(
        &self,
        Parameters(p): Parameters<KbMirrorParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if !principal.admin {
            return error_json("mirror runs require admin");
        }
        let operation = p.operation.as_deref().unwrap_or("export");
        let dry_run = p.dry_run.unwrap_or(self.cfg.kb_mirror_dry_run);
        if operation == "import" {
            if dry_run {
                return error_json("dry_run is not supported for import; leaving the KB unchanged");
            }
            let KbSource::Memory(memory) = &self.git else {
                return error_json("kb import requires the memory backend");
            };
            let git = Git::new(self.cfg.clone());
            return match memory
                .import_git(&git, p.repo.as_deref(), p.replace.unwrap_or(false))
                .await
            {
                Ok(report) => serde_json::to_string_pretty(&report)
                    .unwrap_or_else(|_| error_json("serialize")),
                Err(e) => error_json(&format!("{e:#}")),
            };
        }
        if operation != "export" {
            return error_json("operation must be export or import");
        }
        if let KbSource::Memory(memory) = &self.git {
            let export = GitExport::new(KbMirrorConfig {
                enabled: self.cfg.kb_mirror_enabled,
                remote: self.cfg.kb_mirror_remote.clone(),
                token: self.cfg.kb_mirror_token.clone(),
                dir: self.cfg.kb_mirror_dir.clone(),
                dry_run: self.cfg.kb_mirror_dry_run,
            });
            return match export.run(memory, p.repo.as_deref(), dry_run).await {
                Ok(results) => serde_json::to_string_pretty(&results)
                    .unwrap_or_else(|_| error_json("serialize")),
                Err(e) => error_json(&format!("{e:#}")),
            };
        }
        match self.kbmirror.run(dry_run, p.repo.as_deref()).await {
            Ok(results) => {
                serde_json::to_string_pretty(&results).unwrap_or_else(|_| error_json("serialize"))
            }
            Err(e) => error_json(&format!("{e:#}")),
        }
    }
}

impl RustyMind {
    /// All tools: the core router plus the admin and dist modules' own routers.
    pub fn build_router() -> ToolRouter<RustyMind> {
        Self::tool_router()
            + Self::admin_tool_router()
            + Self::dist_tool_router()
            + Self::agentcfg_tool_router()
            + Self::agentcfg_write_tool_router()
    }

    /// May the caller use `tool` on this endpoint right now? The single gate behind
    /// `tools/list`, MCP calls and the REST door. Order: known tool, module enabled on
    /// the instance, endpoint serves it, user may use the module (and is admin where the
    /// module requires it), request host may reach the module.
    pub fn tool_allowed(&self, parts: &Parts, tool: &str) -> Result<(), String> {
        self.tool_gate(parts, tool, false)
    }

    /// `tool_allowed`, or `listed` = would be allowed with an elevation: a token that must
    /// be elevated first still sees the changing admin tools, so a client learns them once and
    /// the call itself answers with the reason when no elevation is in force.
    fn tool_gate(&self, parts: &Parts, tool: &str, listed: bool) -> Result<(), String> {
        let principal = parts.extensions.get::<Arc<Principal>>().map(|p| p.as_ref());
        let host = parts
            .headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok());
        let mut ctx = parts
            .extensions
            .get::<modules::AccessCtx>()
            .cloned()
            .unwrap_or_default();
        if listed {
            ctx.elevated = true;
        }
        modules::check_tool_ctx(&self.cfg, self.scope, principal, host, tool, &ctx)?;
        // A module that serves a repository is not advertised where none is configured.
        let module = modules::module_of(tool);
        if matches!(module, Some(Module::AgentConfig | Module::AgentConfigWrite))
            && self.cfg.live_settings().agent_config_repo.is_empty()
        {
            return Err(
                "the agent-config module is not configured on this server (AGENT_CONFIG_REPO)"
                    .to_string(),
            );
        }
        if module == Some(Module::AgentConfigWrite) && self.writer.is_none() {
            return Err(
                "writing the agent configuration is not enabled on this server (no writer token)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Tools the caller may use here, as (tool, module, description, input schema).
    pub fn visible_tools(&self, parts: &Parts) -> Vec<rmcp::model::Tool> {
        self.router
            .list_all()
            .into_iter()
            .filter(|t| self.tool_gate(parts, &t.name, true).is_ok())
            .collect()
    }

    /// [`visible_tools`], with the `skill` tool's description replaced by the index of the
    /// skills this caller may use (so a model sees the triggers without any local file).
    pub async fn visible_tools_described(&self, parts: &Parts) -> Vec<rmcp::model::Tool> {
        let mut tools = self.visible_tools(parts);
        if let Some(t) = tools.iter_mut().find(|t| t.name == "skill") {
            if let Some(d) = self.skill_tool_description(parts).await {
                t.description = Some(std::borrow::Cow::Owned(d));
            }
        }
        tools
    }

    /// Run one tool by name with JSON arguments: the REST door. Same gate, same
    /// methods as MCP.
    pub async fn dispatch(
        &self,
        name: &str,
        args: serde_json::Value,
        parts: Parts,
    ) -> Result<String, String> {
        self.tool_allowed(&parts, name)?;
        let args = if args.is_null() { json!({}) } else { args };
        macro_rules! run {
            ($method:ident) => {{
                let p = serde_json::from_value(args)
                    .map_err(|e| format!("bad arguments for {name}: {e}"))?;
                Ok(self.$method(Parameters(p), McpExtension(parts)).await)
            }};
            ($method:ident, none) => {{
                Ok(self.$method(McpExtension(parts)).await)
            }};
        }
        match name {
            "semantic_search" => run!(semantic_search),
            "list_memories" => run!(list_memories),
            "kb_read_page" => run!(kb_read_page),
            "kb_browse" => run!(kb_browse),
            "kb_grep" => run!(kb_grep),
            "semantic_status" => run!(semantic_status, none),
            "kb_cleanup_report" => run!(kb_cleanup_report, none),
            "kb_new" => run!(kb_new),
            "kb_update" => run!(kb_update),
            "kb_archive" => run!(kb_archive),
            "kb_scan" => run!(kb_scan),
            "vault_put" => run!(vault_put),
            "vault_get" => run!(vault_get),
            "vault_list" => run!(vault_list),
            "vault_delete" => run!(vault_delete),
            "vault_history" => run!(vault_history),
            "vault_restore" => run!(vault_restore),
            "vault_grant" => run!(vault_grant),
            "vault_revoke" => run!(vault_revoke),
            "vault_rewrap" => run!(vault_rewrap),
            "vault_mirror" => run!(vault_mirror),
            "kb_mirror" => run!(kb_mirror),
            "rules_get" => run!(rules_get),
            "host_note_get" => run!(host_note_get),
            "skill" => run!(skill),
            "skill_file" => run!(skill_file),
            "rules_set" => run!(rules_set),
            "host_note_set" => run!(host_note_set),
            "skill_put" => run!(skill_put),
            "skill_file_put" => run!(skill_file_put),
            "skill_archive" => run!(skill_archive),
            "dist_list" => run!(dist_list, none),
            "dist_manifest" => run!(dist_manifest),
            "dist_get" => run!(dist_get),
            "admin_users" => run!(admin_users, none),
            "admin_user_set" => run!(admin_user_set),
            "admin_user_rotate" => run!(admin_user_rotate),
            "admin_user_delete" => run!(admin_user_delete),
            "admin_audit" => run!(admin_audit),
            "admin_config" => run!(admin_config, none),
            "admin_settings" => run!(admin_settings, none),
            "admin_setting_set" => run!(admin_setting_set),
            "admin_setting_unset" => run!(admin_setting_unset),
            "admin_elevate" => run!(admin_elevate),
            "admin_elevate_end" => run!(admin_elevate_end),
            "admin_elevations" => run!(admin_elevations, none),
            other => Err(format!("unknown tool {other:?}")),
        }
    }
}

#[tool_handler(
    router = self.router,
    name = "rustymind",
    instructions = "rustyMind: a knowledge base (semantic search, exact grep, an audited write point) and an encrypted, versioned secret vault, split into modules (kb-read, kb-write, vault, mirror, admin); you see only the tools your user and this endpoint may use. Every call is scoped to the authenticated user: read tools enforce the read scope, write tools require write scope, vault tools enforce namespace access. Archived/superseded pages are excluded by default; pass include_archived=true only when history is wanted. Vault values are stored encrypted and never logged."
)]
impl ServerHandler for RustyMind {
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        // Only what the caller may use: a client (and the model behind it) never pays
        // for, or is tempted by, tools it cannot run.
        let tools = match context.extensions.get::<Parts>() {
            Some(parts) => self.visible_tools_described(parts).await,
            None => Vec::new(),
        };
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|v| v >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(ListToolsResult {
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            tools,
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Private),
        })
    }

    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        // Enforced on the call, not only hidden in the list.
        let verdict = match context.extensions.get::<Parts>() {
            Some(parts) => self.tool_allowed(parts, &request.name),
            None => Err("unauthenticated: no principal for this request".to_string()),
        };
        if let Err(msg) = verdict {
            return Ok(CallToolResponse::Complete(
                rmcp::model::CallToolResult::error(vec![rmcp::model::ContentBlock::text(
                    error_json(&msg),
                )]),
            ));
        }
        let tcc = ToolCallContext::new(self, request, context);
        self.router.call(tcc).await
    }
}

/// The principal the auth middleware attached to the HTTP request. rmcp injects the
/// request Parts into every tool call (stateless included), so this is task-safe -
/// unlike a task-local, which does not cross rmcp's spawned handler tasks.
/// Which repository a write goes to. `configured` is `WRITE_REPOS`. With an explicit
/// `requested` repo it must be configured AND in the user's `write_repos`. Without one, the
/// user must be able to write to exactly one configured repository; otherwise the error
/// lists the choices, so an agent can retry with `repo`.
pub(crate) fn resolve_write_repo(
    configured: &[String],
    principal: &Principal,
    requested: Option<&str>,
) -> Result<String, String> {
    if configured.is_empty() {
        return Err("writes are disabled on this instance".into());
    }
    if let Some(r) = requested.map(str::trim).filter(|r| !r.is_empty()) {
        if !configured.iter().any(|c| c == r) {
            return Err(format!(
                "{r} is not a write repository of this server (configured: {})",
                configured.join(", ")
            ));
        }
        if !principal.can_write(r) {
            return Err(format!(
                "user {} has no write scope for {r}",
                principal.name
            ));
        }
        return Ok(r.to_string());
    }
    let allowed: Vec<&String> = configured
        .iter()
        .filter(|c| principal.can_write(c))
        .collect();
    match allowed.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(format!(
            "user {} has no write scope for any write repository (configured: {})",
            principal.name,
            configured.join(", ")
        )),
        many => Err(format!(
            "you can write to several repositories ({}); pass repo",
            many.iter()
                .map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

pub(crate) fn principal_of(parts: &Parts) -> Result<Arc<Principal>, String> {
    parts
        .extensions
        .get::<Arc<Principal>>()
        .cloned()
        .ok_or_else(|| "unauthenticated: no principal for this request".to_string())
}

pub(crate) fn error_json(msg: &str) -> String {
    serde_json::to_string(&json!({"error": msg}))
        .unwrap_or_else(|_| "{\"error\": \"serialize\"}".into())
}

#[cfg(test)]
mod module_tests {
    use super::*;

    fn writer(name: &str, repos: &[&str]) -> Principal {
        Principal {
            name: name.into(),
            admin: false,
            collections: vec![],
            write_repos: repos.iter().map(|r| r.to_string()).collect(),
            modules: vec![],
            bundles: vec![],
            operator: false,
            host: String::new(),
        }
    }

    #[test]
    fn write_repo_resolution() {
        let conf: Vec<String> = vec!["acme/a".into(), "acme/b".into()];
        // exactly one writable repository: no need to name it
        assert_eq!(
            resolve_write_repo(&conf, &writer("u", &["acme/b"]), None).unwrap(),
            "acme/b"
        );
        // a repository outside the user's scope is refused even when it is configured
        assert!(
            resolve_write_repo(&conf, &writer("u", &["acme/b"]), Some("acme/a"))
                .unwrap_err()
                .contains("no write scope")
        );
        // a repository that is not configured is refused even when the user lists it
        assert!(
            resolve_write_repo(&conf, &writer("u", &["acme/z"]), Some("acme/z"))
                .unwrap_err()
                .contains("not a write repository")
        );
        // two writable repositories: the error lists them, naming one works
        let both = writer("u", &["acme/a", "acme/b"]);
        assert!(resolve_write_repo(&conf, &both, None)
            .unwrap_err()
            .contains("acme/a, acme/b"));
        assert_eq!(
            resolve_write_repo(&conf, &both, Some("acme/a")).unwrap(),
            "acme/a"
        );
        // no scope at all, and writes off
        assert!(resolve_write_repo(&conf, &writer("u", &[]), None)
            .unwrap_err()
            .contains("no write scope"));
        assert!(resolve_write_repo(&[], &both, None)
            .unwrap_err()
            .contains("disabled"));
    }

    /// The router, the module table and the REST dispatcher must list exactly the same
    /// tools; adding a tool in one place and forgetting another fails here.
    #[test]
    fn router_table_and_dispatch_agree() {
        let router: std::collections::BTreeSet<String> = RustyMind::build_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        let table: std::collections::BTreeSet<String> = modules::TOOL_MODULES
            .iter()
            .map(|t| t.0.to_string())
            .collect();
        assert_eq!(router, table, "router tools and TOOL_MODULES differ");
        let src = include_str!("mcp.rs");
        for t in &table {
            assert!(
                src.contains(&format!("\"{t}\" => run!(")),
                "dispatch() has no arm for tool {t}"
            );
        }
    }
}
