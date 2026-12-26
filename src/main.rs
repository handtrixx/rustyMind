//! rustyMind - Rust kb service: semantic search over the git kb + single write point
//! + per-user encrypted vault.
//!
//! Serving: MCP streamable HTTP + a small REST API for deploy-time vault bootstrap,
//! Bearer auth against the users registry (per-user principals, fail closed).
//! The authenticated principal rides in the HTTP request extensions; rmcp injects
//! the request Parts into MCP tool calls (Extension<Parts> extractor), REST handlers
//! read the same extension directly. Task-locals do NOT cross rmcp's handler tasks.

mod admin;
mod agentcfg;
mod agentcfg_write;
mod chunker;
mod cidr;
mod cleanup;
mod config;
mod dist;
mod embed;
mod git;
mod git_export;
mod header;
mod identity;
mod indexer;
mod kbmirror;
mod mcp;
mod memory_kb;
mod mirror;
mod modules;
mod oidc;
mod scan;
mod search;
mod settings;
mod source;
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

pub(crate) struct AppState {
    registry: Arc<Registry>,
    hosts: Vec<String>,
    vault: Arc<Vault>,
    /// OpenID Connect login for the GUI, when configured.
    oidc: Arc<oidc::Oidc>,
    /// The live settings (trusted proxies for the client address).
    live: config::Live,
    /// Failed-authentication limiter, keyed by client address.
    limiter: Arc<oidc::AuthLimiter>,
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

/// Auth for everything except /healthz and /auth/*: host allowlist, the failed-auth limiter,
/// then a bearer token from the users registry or - on `/v1/*` only - an OIDC session cookie.
/// On success the principal goes into the request extensions (REST handlers and the MCP
/// service, which reads it from the request parts).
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
    let trusted = state.live.get().trusted_proxies.clone();
    let addr = client_addr(&req, &trusted);
    let ip = client_ip(&req, &trusted);
    let agent = user_agent(&req);
    if let Some(wait) = state.limiter.blocked(&ip) {
        tracing::warn!(target: "access", ip = %ip, retry_after = wait, "throttled after repeated failed authentication");
        return throttled(wait);
    }
    if presented.is_empty() {
        if let Some(resp) = session_auth(&state, req, &ip, addr, &agent, next).await {
            return resp;
        }
        return unauthorized_response();
    }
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
            let elevated = state.vault.elevation_until(&p.name).is_some();
            let mut req = req;
            req.extensions_mut().insert(Arc::new(p));
            let ctx = access_ctx(&req, false, addr, elevated);
            req.extensions_mut().insert(ctx);
            next.run(req).await
        }
        None => {
            state.limiter.record(&ip);
            tracing::warn!(
                target: "access",
                token_fp = %token_fingerprint(&presented),
                method = %req.method(),
                path = %req.uri().path(),
                ip = %ip,
                agent = %agent,
                "unauthorized"
            );
            unauthorized_response()
        }
    }
}

fn unauthorized_response() -> Response {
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

fn throttled(wait: u64) -> Response {
    let mut r = json_response(
        StatusCode::TOO_MANY_REQUESTS,
        serde_json::json!({"error": "too many failed authentications from this address; try again later", "retry_after": wait}),
    );
    if let Ok(v) = HeaderValue::from_str(&wait.to_string()) {
        r.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
    }
    r
}

/// The session-cookie half of authentication. None = no valid session (the caller answers
/// 401); Some = the request was handled (served, or refused with a specific answer).
async fn session_auth(
    state: &Arc<AppState>,
    req: Request,
    ip: &str,
    addr: Option<std::net::IpAddr>,
    agent: &str,
    next: Next,
) -> Option<Response> {
    let oidc = state.oidc.active()?;
    // Sessions are for the GUI: the REST door only, never the MCP endpoints.
    if !req.uri().path().starts_with("/v1/") {
        return None;
    }
    let cookies = req
        .headers()
        .get(axum::http::header::COOKIE)?
        .to_str()
        .ok()?
        .to_string();
    let value = oidc::cookie_value(&cookies, oidc::session_cookie_name(oidc.secure()))?;
    let sess = oidc::Session::decode(oidc.key(), value)?;
    let now = oidc::now_secs();
    if !sess.alive(now, &oidc.settings) {
        return None;
    }
    let principal = state.registry.resolve_name(&sess.user).await?;
    let method = req.method().clone();
    if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        let csrf_ok = req
            .headers()
            .get("x-rm-csrf")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                use subtle::ConstantTimeEq;
                bool::from(v.as_bytes().ct_eq(sess.csrf.as_bytes()))
            });
        let origin_ok = req
            .headers()
            .get(axum::http::header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|o| origin_matches_host(o, req.headers()));
        if !csrf_ok || !origin_ok {
            tracing::warn!(target: "access", principal = %sess.user, ip = %ip, "session request refused: missing or wrong CSRF proof");
            return Some(json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({"error": "CSRF check failed: send the session's X-RM-CSRF header from the same origin"}),
            ));
        }
    }
    if oidc::needs_stepup(req.uri().path()) && !sess.stepup_ok(now, &oidc.settings) {
        state
            .vault
            .audit_action(&sess.user, "stepup-required", req.uri().path());
        return Some(json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "reauthentication required for this action", "reauth": true}),
        ));
    }
    tracing::info!(
        target: "access",
        principal = %principal.name,
        method = %method,
        path = %req.uri().path(),
        ip = %ip,
        agent = %agent,
        auth = "oidc-session",
        "request"
    );
    state.vault.touch_client(&principal.name, ip, agent);
    let mut req = req;
    req.extensions_mut().insert(Arc::new(principal));
    let ctx = access_ctx(&req, true, addr, false);
    req.extensions_mut().insert(ctx);
    let mut resp = next.run(req).await;
    // Slide the idle timeout: reissue the cookie at most once a minute.
    if now.saturating_sub(sess.last) >= 60 {
        let mut renewed = sess.clone();
        renewed.last = now;
        let remaining = sess
            .iat
            .saturating_add(oidc.settings.session_secs)
            .saturating_sub(now);
        let c = oidc::set_cookie(
            oidc::session_cookie_name(oidc.secure()),
            &renewed.encode(oidc.key()),
            remaining,
            oidc.secure(),
        );
        if let Ok(v) = HeaderValue::from_str(&c) {
            resp.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
    }
    Some(resp)
}

/// Is the `Origin` header the same host the request was addressed to?
fn origin_matches_host(origin: &str, headers: &axum::http::HeaderMap) -> bool {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    origin
        .split_once("://")
        .is_some_and(|(_, rest)| rest.trim_end_matches('/') == host)
}

/// The client address: the socket peer, or, when the peer is one of the trusted proxies, the
/// first `X-Forwarded-For` hop. It feeds the access log, the failed-authentication throttle and
/// the address rules of the vault and admin modules.
fn client_addr(req: &Request, trusted: &[cidr::Cidr]) -> Option<std::net::IpAddr> {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let forwarded = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok());
    cidr::client_address(peer, forwarded, trusted)
}

fn access_ctx(
    req: &Request,
    via_session: bool,
    addr: Option<std::net::IpAddr>,
    elevated: bool,
) -> modules::AccessCtx {
    modules::AccessCtx {
        via_session,
        elevated,
        client_ip: addr,
        peer: req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip()),
        forwarded_for: req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    }
}

fn client_ip(req: &Request, trusted: &[cidr::Cidr]) -> String {
    client_addr(req, trusted)
        .map(|a| a.to_string())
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

// --- /auth: OpenID Connect login for the web GUI (no token needed, host rules apply) ----------

async fn auth_host_gate(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if !host_allowed(&req, &state.hosts) {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    next.run(req).await
}

fn html_page(status: StatusCode, title: &str, message: &str) -> Response {
    let esc = |t: &str| {
        t.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    (
        status,
        [
            (axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        format!(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>{t}</title><body style=\"font-family:sans-serif;max-width:40em;margin:3em auto\"><h1>{t}</h1><p>{m}</p><p><a href=\"/ui/\">Back to rustyMind</a></p></body></html>",
            t = esc(title),
            m = esc(message)
        ),
    )
        .into_response()
}

fn redirect_with_cookies(location: &str, cookies: &[String]) -> Response {
    let mut r = (
        StatusCode::FOUND,
        [(axum::http::header::LOCATION, location.to_string())],
    )
        .into_response();
    r.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            r.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
    }
    r
}

fn session_from(req_headers: &axum::http::HeaderMap, oidc: &oidc::Active) -> Option<oidc::Session> {
    let cookies = req_headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    let v = oidc::cookie_value(cookies, oidc::session_cookie_name(oidc.secure()))?;
    let sess = oidc::Session::decode(oidc.key(), v)?;
    sess.alive(oidc::now_secs(), &oidc.settings).then_some(sess)
}

/// `GET /auth/status`: is OIDC login available, and is there a session? The GUI decides what
/// to show from this. The CSRF value is only handed to the session's own browser.
async fn auth_status(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let Some(oidc) = state.oidc.active() else {
        return json_response(
            StatusCode::OK,
            serde_json::json!({"oidc": false, "session": null}),
        );
    };
    let session = session_from(req.headers(), &oidc).map(|s| {
        serde_json::json!({
            "user": s.user,
            "csrf": s.csrf,
            "stepup_until": s.auth_time + oidc.settings.stepup_secs,
        })
    });
    json_response(
        StatusCode::OK,
        serde_json::json!({"oidc": true, "session": session}),
    )
}

/// `GET /auth/login?return=/ui/&reauth=1`: send the browser to the identity provider.
async fn auth_login(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(oidc) = state.oidc.active() else {
        return html_page(
            StatusCode::NOT_FOUND,
            "Not available",
            "OpenID Connect login is not configured on this server.",
        );
    };
    let ret = q.get("return").map(String::as_str).unwrap_or("/ui/");
    let reauth = q.get("reauth").is_some_and(|v| v == "1");
    match oidc.login_redirect(ret, reauth).await {
        Ok((url, cookie)) => redirect_with_cookies(&url, &[cookie]),
        Err(e) => {
            tracing::warn!("oidc login: {e}");
            html_page(
                StatusCode::BAD_GATEWAY,
                "Sign-in unavailable",
                "The identity provider could not be reached. Try again in a moment.",
            )
        }
    }
}

/// `GET /auth/callback`: the identity provider sends the browser back here with a code.
async fn auth_callback(
    State(state): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
    req: Request,
) -> Response {
    let Some(oidc) = state.oidc.active() else {
        return html_page(
            StatusCode::NOT_FOUND,
            "Not available",
            "OpenID Connect login is not configured on this server.",
        );
    };
    let ip = client_ip(&req, &state.live.get().trusted_proxies);
    if let Some(wait) = state.limiter.blocked(&ip) {
        return throttled(wait);
    }
    let fail = |status: StatusCode, why: &str| {
        state.limiter.record(&ip);
        tracing::warn!(target: "access", ip = %ip, reason = %why, "oidc login refused");
        state.vault.audit_action("-", "oidc-denied", why);
        let mut r = html_page(status, "Sign-in refused", why);
        if let Ok(v) = HeaderValue::from_str(&oidc::clear_cookie(
            oidc::login_cookie_name(oidc.secure()),
            oidc.secure(),
        )) {
            r.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
        r
    };
    if q.contains_key("error") {
        return fail(
            StatusCode::FORBIDDEN,
            "the identity provider reported an error",
        );
    }
    let (Some(code), Some(st)) = (q.get("code"), q.get("state")) else {
        return fail(StatusCode::BAD_REQUEST, "the callback has no code or state");
    };
    let login_cookie = req
        .headers()
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| oidc::cookie_value(c, oidc::login_cookie_name(oidc.secure())))
        .map(str::to_string);
    let (claims, login) = match oidc.callback(code, st, login_cookie.as_deref()).await {
        Ok(x) => x,
        Err(e) => return fail(StatusCode::FORBIDDEN, &e),
    };
    let user = match oidc::map_identity(&state.registry.snapshot().await, &claims) {
        Ok(u) => u,
        Err(e) => return fail(StatusCode::FORBIDDEN, &e),
    };
    let now = oidc::now_secs();
    let auth_time = claims.auth_time.unwrap_or(now);
    if login.reauth && auth_time + 120 < now {
        return fail(
            StatusCode::FORBIDDEN,
            "the identity provider did not ask you to authenticate again",
        );
    }
    let sess = oidc::Session::new(&user, auth_time.min(now), now);
    state.vault.audit_action(
        &user,
        "oidc-login",
        &format!("amr={}", claims.amr.join("+")),
    );
    tracing::info!(target: "access", principal = %user, ip = %ip, "oidc login");
    redirect_with_cookies(
        &login.ret,
        &[
            oidc::set_cookie(
                oidc::session_cookie_name(oidc.secure()),
                &sess.encode(oidc.key()),
                oidc.settings.session_secs,
                oidc.secure(),
            ),
            oidc::clear_cookie(oidc::login_cookie_name(oidc.secure()), oidc.secure()),
        ],
    )
}

/// `POST /auth/logout`: forget the session. Needs the CSRF header like any state change.
async fn auth_logout(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let Some(oidc) = state.oidc.active() else {
        return json_response(StatusCode::OK, serde_json::json!({"ok": true}));
    };
    if let Some(sess) = session_from(req.headers(), &oidc) {
        let given = req
            .headers()
            .get("x-rm-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        use subtle::ConstantTimeEq;
        if !bool::from(given.as_bytes().ct_eq(sess.csrf.as_bytes())) {
            return json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({"error": "CSRF check failed"}),
            );
        }
        state.vault.audit_action(&sess.user, "oidc-logout", "-");
    }
    let mut r = json_response(StatusCode::OK, serde_json::json!({"ok": true}));
    if let Ok(v) = HeaderValue::from_str(&oidc::clear_cookie(
        oidc::session_cookie_name(oidc.secure()),
        oidc.secure(),
    )) {
        r.headers_mut().append(axum::http::header::SET_COOKIE, v);
    }
    r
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
        .visible_tools_described(&parts)
        .await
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

    // The settings file overrides the environment for the settings it names, so it is read first.
    settings::init(&settings::path_from_env()).map_err(anyhow::Error::msg)?;
    let cfg = Arc::new(Config::from_env()?);
    let settings = Arc::new(settings::Settings::new(
        &cfg.settings_file,
        cfg.live.clone(),
    ));
    {
        // A hand edit of the file is picked up within seconds.
        let settings = settings.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                settings.reload_if_changed();
            }
        });
    }
    tracing::info!(
        "rustymind starting: repos={} embed={} redis={} writes={} vault={} mirror={} kb_mirror={}",
        cfg.git_repos.join(","),
        cfg.embed_model,
        cfg.redis_url,
        if cfg.writes_enabled() {
            format!("on ({})", cfg.write_repos().join(","))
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
    let git_writer = if cfg.write_gitea_token.is_some() {
        Some(write::Writer::new((*cfg).clone(), Some(store.clone())))
    } else {
        None
    };
    let (git, kb_writer) = match cfg.kb_storage_backend {
        config::KbStorageBackend::Git => {
            let source = source::KbSource::Git(Box::new(git::Git::new((*cfg).clone())));
            let writer = git_writer
                .clone()
                .map(|writer| memory_kb::KbWriter::Git(Box::new(writer)));
            (source, writer)
        }
        config::KbStorageBackend::Memory => {
            let memory = memory_kb::MemoryKb::from_env(
                (*cfg).clone(),
                cfg.kb_memory_path.clone(),
                "KB_ENCRYPTION_KEY",
            )
            .await?;
            let writer = Some(memory_kb::KbWriter::Memory(memory.clone()));
            (source::KbSource::Memory(memory), writer)
        }
    };
    let writer = git_writer;
    let embedder = embed::Embedder::new((*cfg).clone());
    let searcher = search::Searcher::new(store.clone(), embedder.clone(), (*cfg).clone());
    let indexer = Arc::new(indexer::Indexer::new(
        store.clone(),
        git.clone(),
        embedder.clone(),
        (*cfg).clone(),
    ));
    tokio::spawn(indexer.clone().run());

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
        git_adapter: git::Git::new((*cfg).clone()),
        searcher,
        indexer,
        writer,
        kb_writer,
        vault: vault.clone(),
        mirror: mirror.clone(),
        kbmirror: kbmirror.clone(),
        registry: registry.clone(),
        agentcfg: Arc::new(agentcfg::AgentConfigCache::default()),
        cfg: (*cfg).clone(),
        settings: settings.clone(),
        scope: None,
        router: Arc::new(mcp::RustyMind::build_router()),
    };

    if cfg.session_secret.is_none() && cfg.live_settings().oidc.is_some() {
        tracing::warn!(
            "SESSION_SECRET is unset: sessions are signed with a key made at start and end when the service restarts"
        );
    }
    if let Some(o) = &cfg.live_settings().oidc {
        tracing::info!("oidc login enabled (issuer {})", o.issuer);
    }
    let state = Arc::new(AppState {
        registry,
        hosts: cfg.allowed_hosts.clone(),
        vault,
        oidc: Arc::new(oidc::Oidc::new(
            cfg.live.clone(),
            cfg.session_secret.clone(),
        )),
        live: cfg.live.clone(),
        limiter: Arc::new(oidc::AuthLimiter::new(cfg.live.clone())),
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
    let auth_routes = Router::new()
        .route("/auth/status", get(auth_status))
        .route("/auth/login", get(auth_login))
        .route("/auth/callback", get(auth_callback))
        .route("/auth/logout", post(auth_logout))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_host_gate,
        ))
        .with_state(state.clone());
    let protected = protected
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state);

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .merge(auth_routes)
        .merge(protected);
    if cfg.ui_enabled {
        app = app.merge(ui::router());
    }

    let addr = format!("0.0.0.0:{}", cfg.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("rustymind listening on {addr}{} + /v1/vault", cfg.mcp_path);
    tracing::info!("running as {}", config::runtime_info());
    // Graceful shutdown: docker stop sends SIGTERM - stop accepting, let
    // in-flight requests finish within the grace period, then exit. Background
    // tasks (indexer, mirrors) are idempotent and resume on the next start.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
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
        let trusted = cidr::parse_list(&["127.0.0.0/8".to_string()]).unwrap();
        let from = |peer: &str, xff: Option<&str>| {
            let mut b = Request::builder();
            if let Some(x) = xff {
                b = b.header("x-forwarded-for", x);
            }
            let mut req = b.body(axum::body::Body::empty()).unwrap();
            req.extensions_mut().insert(axum::extract::ConnectInfo(
                format!("{peer}:4000")
                    .parse::<std::net::SocketAddr>()
                    .unwrap(),
            ));
            req
        };
        // from a trusted proxy the first hop is the client; from anyone else the header is ignored
        assert_eq!(
            client_ip(
                &from("127.0.0.1", Some("203.0.113.7, 198.51.100.2")),
                &trusted
            ),
            "203.0.113.7"
        );
        assert_eq!(
            client_ip(&from("198.51.100.9", Some("203.0.113.7")), &trusted),
            "198.51.100.9"
        );
        assert_eq!(client_ip(&from("127.0.0.1", None), &trusted), "127.0.0.1");
        let bare = Request::builder().body(axum::body::Body::empty()).unwrap();
        assert_eq!(client_ip(&bare, &trusted), "-");
    }
}
