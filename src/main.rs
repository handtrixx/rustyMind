//! rustyMind - Rust kb service: semantic search over the git kb + single write point
//! + per-user encrypted vault.
//!
//! Serving: MCP streamable HTTP + a small REST API for deploy-time vault bootstrap,
//! Bearer auth against the users registry (per-user principals, fail closed).
//! The authenticated principal rides in the HTTP request extensions; rmcp injects
//! the request Parts into MCP tool calls (Extension<Parts> extractor), REST handlers
//! read the same extension directly. Task-locals do NOT cross rmcp's handler tasks.

mod admin;
mod chunker;
mod cleanup;
mod config;
mod dist;
mod embed;
mod git;
mod header;
mod identity;
mod indexer;
mod kbmirror;
mod mcp;
mod mirror;
mod modules;
mod scan;
mod search;
mod store;
mod ui;
mod vault;
mod write;

use axum::extract::{Extension, Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use config::Config;
use identity::{Principal, Registry};
use kbmirror::{KbMirror, KbMirrorConfig};
use mirror::{MirrorConfig, VaultwardenMirror};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use serde::Deserialize;
use std::sync::Arc;
use vault::Vault;

struct AppState {
    registry: Arc<Registry>,
    hosts: Vec<String>,
    vault: Arc<Vault>,
    /// The all-modules server: the shared gate and the REST tool door use it.
    server: mcp::RustyMind,
}

fn host_allowed(req: &Request, allowed: &[String]) -> bool {
    req.headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|host| config::host_matches(host, allowed))
}

fn bearer(req: &Request) -> &str {
    req.headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            if v.len() > 7 && v[..7].eq_ignore_ascii_case("bearer ") {
                &v[7..]
            } else {
                ""
            }
        })
        .unwrap_or("")
}

/// Auth for everything except /healthz: host allowlist, then the users registry.
/// On success the principal goes into the request extensions (REST handlers) AND
/// into a task-local scope (MCP tool handlers, which cannot see request parts).
async fn auth_middleware(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if !host_allowed(&req, &state.hosts) {
        return (
            StatusCode::FORBIDDEN,
            [(axum::http::header::CONTENT_TYPE, "text/plain")],
            "host not allowed",
        )
            .into_response();
    }
    let presented = bearer(&req).to_string();
    let ip = client_ip(&req);
    let agent = user_agent(&req);
    match state.registry.resolve(&presented).await {
        Some(p) => {
            // One access line per authenticated request (principal name, never the
            // token) + a persistent last-seen record, so "who still uses this token"
            // can be answered after the container log has rotated.
            tracing::info!(
                target: "access",
                principal = %p.name,
                method = %req.method(),
                path = %req.uri().path(),
                ip = %ip,
                agent = %agent,
                "request"
            );
            state.vault.touch_client(&p.name, &ip, &agent);
            let mut req = req;
            req.extensions_mut().insert(Arc::new(p));
            next.run(req).await
        }
        None => {
            tracing::warn!(
                target: "access",
                token_fp = %token_fingerprint(&presented),
                method = %req.method(),
                path = %req.uri().path(),
                ip = %ip,
                agent = %agent,
                "unauthorized"
            );
            (
                StatusCode::UNAUTHORIZED,
                [(
                    axum::http::header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer"),
                )],
                "unauthorized",
            )
                .into_response()
        }
    }
}

/// Client address for logging only: the first X-Forwarded-For hop (Traefik sets it),
/// else X-Real-IP, else "-". Not used for any access decision.
fn client_ip(req: &Request) -> String {
    let h = req.headers();
    h.get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .or_else(|| h.get("x-real-ip").and_then(|v| v.to_str().ok()))
        .map(|v| v.trim().chars().take(64).collect::<String>())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "-".to_string())
}

fn user_agent(req: &Request) -> String {
    req.headers()
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect::<String>()
        })
        .unwrap_or_default()
}

/// Short, non-reversible tag for a REJECTED token: lets repeated failures from the
/// same stale token be correlated without ever logging the token itself.
fn token_fingerprint(presented: &str) -> String {
    use sha2::{Digest, Sha256};
    if presented.is_empty() {
        return "none".to_string();
    }
    let d = Sha256::digest(presented.as_bytes());
    d.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

async fn healthz() -> impl IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "text/plain")], "ok")
}

// --- REST vault API (deploy-time bootstrap: fetch secrets into process env) ----

#[derive(Deserialize)]
struct VaultPutBody {
    #[serde(default)]
    namespace: Option<String>,
    key: String,
    value: String,
    /// Keep this entry out of the Vaultwarden mirror (default false).
    #[serde(default)]
    no_mirror: bool,
    /// Descriptors (kind/tags/status/consumers/note/file_name/file_mode); omitted =
    /// keep the entry's existing metadata.
    #[serde(default)]
    meta: Option<vault::EntryMeta>,
}

#[derive(Deserialize)]
struct VaultDeleteBody {
    namespace: Option<String>,
    key: String,
}

#[derive(Deserialize)]
struct VaultRestoreBody {
    namespace: Option<String>,
    key: String,
    version: i64,
}

#[derive(Deserialize)]
struct VaultRewrapBody {
    user: String,
    /// "stage" | "commit" | "abort"
    action: String,
    /// Required for "stage" only.
    #[serde(default)]
    new_token: Option<String>,
}

fn json_response(status: StatusCode, v: serde_json::Value) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&v).unwrap_or_default(),
    )
        .into_response()
}

/// Error mapping: "no access" -> 403 so a misconfigured consumer fails loudly
/// instead of starting without its secrets; everything else -> 400.
fn vault_err(e: &anyhow::Error) -> Response {
    let msg = format!("{e:#}");
    let status = if msg.contains("no access to namespace") || msg.contains("requires admin") {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::BAD_REQUEST
    };
    json_response(status, serde_json::json!({"error": msg}))
}

/// The one decision for module-bound routes: the same `tool_allowed` rules MCP uses
/// (module enabled, user may use it, request host allowed), so the transports cannot
/// disagree. `tool` names any tool of the module the route belongs to.
async fn gate(state: &AppState, tool: &str, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(msg) = state.server.tool_allowed(&parts, tool) {
        return json_response(StatusCode::FORBIDDEN, serde_json::json!({"error": msg}));
    }
    next.run(Request::from_parts(parts, body)).await
}

async fn vault_gate(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    gate(&state, "vault_get", req, next).await
}

async fn rewrap_gate(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    gate(&state, "vault_rewrap", req, next).await
}

// --- REST tool door: every tool, same code as MCP ---------------------------------

/// Map a tool's JSON answer to an HTTP status: an `error` field is a 4xx, anything
/// else 200. The body is always the tool's own JSON.
fn tool_status(v: &serde_json::Value) -> StatusCode {
    let Some(err) = v.get("error").and_then(|e| e.as_str()) else {
        return StatusCode::OK;
    };
    let e = err.to_lowercase();
    if e.contains("unauthenticated") {
        StatusCode::UNAUTHORIZED
    } else if e.contains("no access")
        || e.contains("requires admin")
        || e.contains("not served")
        || e.contains("not enabled")
        || e.contains("may not use")
        || e.contains("scope")
    {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::BAD_REQUEST
    }
}

/// `GET /v1/me`: who the token belongs to and what it may do.
async fn rest_me(Extension(p): Extension<Arc<Principal>>) -> Response {
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "name": p.name, "admin": p.admin, "collections": p.collections,
            "write_repos": p.write_repos,
            "modules": p.modules.iter().map(|m| m.name()).collect::<Vec<_>>(),
            "version": env!("CARGO_PKG_VERSION"),
        }),
    )
}

/// `GET /v1/modules`: every module with its tools and whether this caller can use it.
async fn rest_modules(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let cfg = &state.server.cfg;
    let out: Vec<serde_json::Value> = modules::MODULES
        .iter()
        .map(|(m, name, desc, admin_only)| {
            let tools = m.tools();
            let usable = tools
                .first()
                .is_some_and(|t| state.server.tool_allowed(&parts, t).is_ok());
            serde_json::json!({
                "name": name, "description": desc, "admin_only": admin_only,
                "enabled": cfg.module_enabled(*m), "usable": usable, "tools": tools,
            })
        })
        .collect();
    json_response(StatusCode::OK, serde_json::json!({"modules": out}))
}

/// `GET /v1/tools[?module=name]`: the tools this caller may use, with input schemas.
async fn rest_tools(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    let want = q.get("module").and_then(|m| modules::Module::parse(m));
    if q.contains_key("module") && want.is_none() {
        return err_response("unknown module");
    }
    let tools: Vec<serde_json::Value> = state
        .server
        .visible_tools(&parts)
        .into_iter()
        .filter_map(|t| {
            let module = modules::module_of(&t.name)?;
            if want.is_some_and(|w| w != module) {
                return None;
            }
            let mut v = serde_json::to_value(&t).ok()?;
            v["module"] = serde_json::json!(module.name());
            Some(v)
        })
        .collect();
    json_response(StatusCode::OK, serde_json::json!({"tools": tools}))
}

/// `POST /v1/tools/<name>` with a JSON object of arguments.
async fn rest_tool(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(name): axum::extract::Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, 2 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return err_response("request body too large (limit 2 MiB)"),
    };
    let args: serde_json::Value = if bytes.is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => return err_response(&format!("body must be a JSON object: {e}")),
        }
    };
    match state.server.dispatch(&name, args, parts).await {
        Ok(text) => {
            let v = serde_json::from_str::<serde_json::Value>(&text)
                .unwrap_or_else(|_| serde_json::json!({ "text": text }));
            json_response(tool_status(&v), v)
        }
        Err(msg) => {
            let status = if msg.starts_with("unknown tool") {
                StatusCode::NOT_FOUND
            } else if msg.starts_with("unauthenticated") {
                StatusCode::UNAUTHORIZED
            } else if msg.starts_with("bad arguments") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::FORBIDDEN
            };
            json_response(status, serde_json::json!({"error": msg}))
        }
    }
}

fn entry_json(e: &vault::EntryFull) -> serde_json::Value {
    serde_json::json!({
        "namespace": e.namespace, "key": e.key, "value": e.value, "no_mirror": e.no_mirror,
        "version": e.version, "updated": e.updated, "updated_by": e.updated_by,
        "meta": e.meta, "fp": e.fp
    })
}

/// `?ns=a,b&tag=x&prefix=y&retired=1`
async fn vault_entries(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Arc<Principal>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let filter = vault::EntryFilter {
        namespaces: q.get("ns").map(|v| {
            v.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        }),
        tag: q.get("tag").cloned().filter(|v| !v.is_empty()),
        prefix: q.get("prefix").cloned().filter(|v| !v.is_empty()),
        include_retired: q.get("retired").is_some_and(|v| v == "1" || v == "true"),
    };
    match state.vault.entries_filtered(&p, &filter).await {
        Ok(entries) => json_response(
            StatusCode::OK,
            serde_json::json!({
                "principal": p.name,
                "entries": entries.iter().map(entry_json).collect::<Vec<_>>()
            }),
        ),
        Err(e) => vault_err(&e),
    }
}

async fn vault_put(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Arc<Principal>>,
    axum::Json(body): axum::Json<VaultPutBody>,
) -> Response {
    let namespace = body.namespace.unwrap_or_else(|| p.name.clone());
    match state
        .vault
        .put_with_meta(
            &p,
            &namespace,
            &body.key,
            &body.value,
            body.no_mirror,
            body.meta,
        )
        .await
    {
        Ok(version) => json_response(
            StatusCode::OK,
            serde_json::json!({"ok": true, "version": version}),
        ),
        Err(e) => vault_err(&e),
    }
}

async fn vault_delete(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Arc<Principal>>,
    axum::Json(body): axum::Json<VaultDeleteBody>,
) -> Response {
    let namespace = body.namespace.unwrap_or_else(|| p.name.clone());
    match state.vault.delete(&p, &namespace, &body.key).await {
        Ok(deleted) => json_response(
            StatusCode::OK,
            serde_json::json!({"ok": true, "deleted": deleted}),
        ),
        Err(e) => vault_err(&e),
    }
}

/// `?ns=&key=` - versions of one entry, never values.
async fn vault_history(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Arc<Principal>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(key) = q.get("key").filter(|k| !k.is_empty()) else {
        return err_response("history needs ?key=");
    };
    let namespace = q.get("ns").cloned().unwrap_or_else(|| p.name.clone());
    match state.vault.history(&p, &namespace, key).await {
        Ok(items) => json_response(
            StatusCode::OK,
            serde_json::json!({
                "namespace": namespace, "key": key,
                "versions": items.iter().map(|h| serde_json::json!({
                    "version": h.version, "saved": h.saved, "saved_by": h.saved_by,
                    "state": h.state, "fp": h.fp, "meta": h.meta
                })).collect::<Vec<_>>()
            }),
        ),
        Err(e) => vault_err(&e),
    }
}

async fn vault_restore(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Arc<Principal>>,
    axum::Json(body): axum::Json<VaultRestoreBody>,
) -> Response {
    let namespace = body.namespace.unwrap_or_else(|| p.name.clone());
    match state
        .vault
        .restore(&p, &namespace, &body.key, body.version)
        .await
    {
        Ok(version) => json_response(
            StatusCode::OK,
            serde_json::json!({"ok": true, "version": version}),
        ),
        Err(e) => vault_err(&e),
    }
}

async fn vault_rewrap(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Arc<Principal>>,
    axum::Json(body): axum::Json<VaultRewrapBody>,
) -> Response {
    let out = match body.action.as_str() {
        "stage" => match body.new_token.as_deref() {
            Some(t) => state
                .vault
                .rewrap_stage(&p, &body.user, t)
                .await
                .map(report_json),
            None => return err_response("stage needs new_token"),
        },
        "commit" => state
            .vault
            .rewrap_commit(&p, &body.user)
            .await
            .map(report_json),
        "abort" => state
            .vault
            .rewrap_abort(&p, &body.user)
            .await
            .map(|n| serde_json::json!({"dropped": n})),
        other => return err_response(&format!("unknown action {other:?} (stage|commit|abort)")),
    };
    match out {
        Ok(v) => json_response(StatusCode::OK, v),
        Err(e) => vault_err(&e),
    }
}

fn report_json(r: vault::RewrapReport) -> serde_json::Value {
    serde_json::json!({"namespaces": r.namespaces, "failed": r.failed})
}

fn err_response(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&serde_json::json!({"error": msg})).unwrap_or_default(),
    )
        .into_response()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,rustymind=debug".into()),
        )
        .init();

    let cfg = Arc::new(Config::from_env()?);
    tracing::info!(
        "rustymind starting: repos={} embed={} redis={} writes={} vault={} mirror={} kb_mirror={}",
        cfg.git_repos.join(","),
        cfg.embed_model,
        cfg.redis_url,
        if cfg.writes_enabled() {
            format!("on ({})", cfg.write_repo.clone().unwrap_or_default())
        } else {
            "off".to_string()
        },
        cfg.vault_db,
        if cfg.mirror_enabled {
            format!(
                "vaultwarden on ({} every {}h)",
                cfg.vaultwarden_org, cfg.mirror_interval_hours
            )
        } else {
            "off".to_string()
        },
        if cfg.kb_mirror_enabled {
            format!(
                "on ({} every {}h)",
                cfg.kb_mirror_remote.clone().unwrap_or_default(),
                cfg.kb_mirror_interval_hours
            )
        } else {
            "off".to_string()
        },
    );

    let registry = Arc::new(Registry::new(&cfg.users_file));
    let vault = Arc::new(Vault::open(&cfg.vault_db, registry.clone())?);

    let store = store::Store::connect(&cfg).await?;
    let git = git::Git::new((*cfg).clone());
    let embedder = embed::Embedder::new((*cfg).clone());
    let searcher = search::Searcher::new(store.clone(), embedder.clone(), (*cfg).clone());
    let indexer = Arc::new(indexer::Indexer::new(
        store.clone(),
        git.clone(),
        embedder.clone(),
        (*cfg).clone(),
    ));
    tokio::spawn(indexer.clone().run());

    let writer = if cfg.writes_enabled() {
        Some(write::Writer::new((*cfg).clone()))
    } else {
        None
    };

    // Optional mirrors (both off by default; configured through the environment).
    let mirror = Arc::new(VaultwardenMirror::new(
        vault.clone(),
        MirrorConfig {
            enabled: cfg.mirror_enabled,
            url: cfg.vaultwarden_url.clone(),
            account: cfg.vaultwarden_account.clone(),
            password: cfg.vaultwarden_password.clone(),
            client_id: cfg.vaultwarden_client_id.clone(),
            org_name: cfg.vaultwarden_org.clone(),
            org_id: cfg.vaultwarden_org_id.clone(),
            collection_prefix: cfg.mirror_prefix.clone(),
            dry_run: cfg.mirror_dry_run,
        },
    ));
    let kbmirror = Arc::new(KbMirror::new(
        KbMirrorConfig {
            enabled: cfg.kb_mirror_enabled,
            remote: cfg.kb_mirror_remote.clone(),
            token: cfg.kb_mirror_token.clone(),
            dir: cfg.kb_mirror_dir.clone(),
            dry_run: cfg.kb_mirror_dry_run,
        },
        cfg.gitea_url.clone(),
        cfg.gitea_token.clone(),
        cfg.git_repos.clone(),
    ));

    // Interval tasks: first run 60 s after boot (a restart storm must not hit the
    // Vaultwarden login rate limit), then every interval. Both log outcomes and
    // keep running on errors.
    if cfg.mirror_enabled {
        let m = mirror.clone();
        let hours = cfg.mirror_interval_hours.max(1);
        let dry = cfg.mirror_dry_run;
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            loop {
                match m.run(dry).await {
                    Ok(s) => tracing::info!("vaultwarden mirror: {}", s.summary_line()),
                    Err(e) => tracing::warn!("vaultwarden mirror failed: {e:#}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(hours * 3600)).await;
            }
        });
    }
    if cfg.kb_mirror_enabled {
        let m = kbmirror.clone();
        let hours = cfg.kb_mirror_interval_hours.max(1);
        let dry = cfg.kb_mirror_dry_run;
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            loop {
                match m.run(dry, None).await {
                    Ok(results) => {
                        for r in &results {
                            tracing::info!(
                                "kb git mirror: {} fetched={} pushed={} ok={}",
                                r.repo,
                                r.fetched,
                                r.pushed,
                                r.ok
                            );
                        }
                    }
                    Err(e) => tracing::warn!("kb git mirror failed: {e:#}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(hours * 3600)).await;
            }
        });
    }

    let server = mcp::RustyMind {
        store,
        git,
        searcher,
        indexer,
        writer,
        vault: vault.clone(),
        mirror: mirror.clone(),
        kbmirror: kbmirror.clone(),
        registry: registry.clone(),
        cfg: (*cfg).clone(),
        scope: None,
        router: Arc::new(mcp::RustyMind::build_router()),
    };

    let state = Arc::new(AppState {
        registry,
        hosts: cfg.allowed_hosts.clone(),
        vault,
        server: server.clone(),
    });

    let mcp_service = StreamableHttpService::new(
        {
            let server = server.clone();
            move || Ok::<_, std::io::Error>(server.clone())
        },
        LocalSessionManager::default().into(),
        // rmcp's own DNS-rebinding protection defaults to loopback-only Host
        // values - behind a public route (Host: kb.example.com) that 403s
        // every MCP call (a loopback check alone cannot catch this).
        // Feed it the same ALLOWED_HOSTS the auth middleware uses; entries are
        // "host" or "host:port", port-less entries match any port.
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_allowed_hosts(cfg.allowed_hosts.clone()),
    );

    // Vault REST routes sit behind the shared module gate (enabled, allowed for this
    // user, allowed host); the layers run outermost-last, so auth still happens first.
    let vault_routes = Router::new()
        .route("/v1/vault/entries", get(vault_entries))
        .route("/v1/vault/entry", post(vault_put).delete(vault_delete))
        .route("/v1/vault/history", get(vault_history))
        .route("/v1/vault/restore", post(vault_restore))
        .route_layer(middleware::from_fn_with_state(state.clone(), vault_gate));
    let rewrap_routes = Router::new()
        .route("/v1/vault/rewrap", post(vault_rewrap))
        .route_layer(middleware::from_fn_with_state(state.clone(), rewrap_gate));

    // The REST tool door: every tool, gated per tool inside `dispatch`.
    let tool_routes = Router::new()
        .route("/v1/me", get(rest_me))
        .route("/v1/modules", get(rest_modules))
        .route("/v1/tools", get(rest_tools))
        .route("/v1/tools/{name}", post(rest_tool));

    let mut protected = Router::new()
        .route_service(cfg.mcp_path.as_str(), mcp_service)
        .merge(vault_routes)
        .merge(rewrap_routes)
        .merge(tool_routes);
    // One scoped MCP endpoint per enabled module: `/mcp/<module>` serves only that
    // module's tools, so a gateway can federate a small surface (and its model pays for
    // only that surface).
    for m in cfg.modules.iter().copied() {
        let scoped = {
            let mut s = server.clone();
            s.scope = Some(m);
            s
        };
        let svc = StreamableHttpService::new(
            move || Ok::<_, std::io::Error>(scoped.clone()),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(false)
                .with_json_response(true)
                .with_allowed_hosts(cfg.allowed_hosts.clone()),
        );
        protected = protected.route_service(&format!("{}/{}", cfg.mcp_path, m.name()), svc);
    }
    let protected = protected
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state);

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .merge(protected);
    if cfg.ui_enabled {
        app = app.merge(ui::router());
    }

    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("rustymind listening on {addr}{} + /v1/vault", cfg.mcp_path);
    // Graceful shutdown: docker stop sends SIGTERM - stop accepting, let
    // in-flight requests finish within the grace period, then exit. Background
    // tasks (indexer, mirrors) are idempotent and resume on the next start.
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            tracing::info!("shutdown signal received - draining connections");
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_fingerprint_is_short_stable_and_not_the_token() {
        let a = token_fingerprint("some-rejected-token-value");
        assert_eq!(a.len(), 8);
        assert_eq!(a, token_fingerprint("some-rejected-token-value"));
        assert_ne!(a, token_fingerprint("another-token"));
        assert!(!"some-rejected-token-value".contains(&a));
        assert_eq!(token_fingerprint(""), "none");
    }

    #[test]
    fn client_ip_takes_first_forwarded_hop() {
        let req = Request::builder()
            .header("x-forwarded-for", "203.0.113.7, 198.51.100.2")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(client_ip(&req), "203.0.113.7");
        let bare = Request::builder().body(axum::body::Body::empty()).unwrap();
        assert_eq!(client_ip(&bare), "-");
    }
}
