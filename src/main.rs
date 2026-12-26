//! rustyMind - Rust kb service: semantic search over the git kb + single write point.
//!
//! Serving: MCP streamable HTTP + a small REST API, Bearer auth against the users
//! registry (per-user principals, fail closed). Audit history and elevations are
//! kept separately from the knowledge-base index.
//! The authenticated principal rides in the HTTP request extensions; rmcp injects
//! the request Parts into MCP tool calls (Extension<Parts> extractor), REST handlers
//! read the same extension directly. Task-locals do NOT cross rmcp's handler tasks.

mod admin;
mod agentcfg;
mod agentcfg_write;
mod audit;
mod chunker;
mod cidr;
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
mod modules;
mod oidc;
mod scan;
mod search;
mod settings;
mod store;
mod ui;
mod write;

use audit::Audit;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use config::Config;
use identity::{root_urls_overlap, Principal, Registry};
use kbmirror::{KbMirror, KbMirrorConfig};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use std::sync::Arc;

pub(crate) struct AppState {
    registry: Arc<Registry>,
    hosts: Vec<String>,
    audit: Arc<Audit>,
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

/// Root-bound users may use only their assigned MCP root (or a subpath below it).
/// Legacy users and non-MCP REST routes keep the existing behavior.
fn root_path_allowed(root_url: &str, path: &str, mcp_path: &str) -> bool {
    if root_url.is_empty() {
        return true;
    }
    let in_mcp = path == mcp_path
        || path
            .strip_prefix(mcp_path)
            .is_some_and(|rest| rest.starts_with('/'));
    if !in_mcp {
        return true;
    }
    // Root-bound MCP paths are canonical ASCII paths. Reject traversal,
    // repeated separators, and encoded path tricks before routing.
    if path.contains('%') {
        return false;
    }
    let without_trailing_slash = path.strip_suffix('/').unwrap_or(path);
    if without_trailing_slash[1..]
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return false;
    }
    path == root_url
        || path
            .strip_prefix(root_url)
            .is_some_and(|rest| rest.starts_with('/'))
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
            if !root_path_allowed(&p.root_url, req.uri().path(), &state.server.cfg.mcp_path) {
                state.limiter.record(&ip);
                return unauthorized_response();
            }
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
            state.audit.touch_client(&p.name, &ip, &agent);
            let elevated = state.audit.elevation_until(&p.name).is_some();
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
            .audit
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
    state.audit.touch_client(&principal.name, ip, agent);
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
/// the address rules of the mirror and admin modules.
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

fn json_response(status: StatusCode, v: serde_json::Value) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&v).unwrap_or_default(),
    )
        .into_response()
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
        state.audit.audit_action("-", "oidc-denied", why);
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
    state.audit.audit_action(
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
        state.audit.audit_action(&sess.user, "oidc-logout", "-");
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
        "rustymind starting: repos={} embed={} redis={} writes={} audit={} kb_mirror={}",
        cfg.git_repos.join(","),
        cfg.embed_model,
        cfg.redis_url,
        if cfg.writes_enabled() {
            format!("on ({})", cfg.write_repos().join(","))
        } else {
            "off".to_string()
        },
        cfg.audit_db,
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
    let audit = Arc::new(Audit::open(&cfg.audit_db, registry.clone())?);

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

    let writer = if cfg.write_gitea_token.is_some() {
        Some(write::Writer::new((*cfg).clone(), Some(store.clone())))
    } else {
        None
    };

    // Optional kb git mirror (off by default; configured through the environment).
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

    // Interval task for the kb git mirror. Errors are logged and the task keeps running.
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
        audit: audit.clone(),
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
        audit,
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

    // The REST tool door: every tool, gated per tool inside `dispatch`.
    let tool_routes = Router::new()
        .route("/v1/me", get(rest_me))
        .route("/v1/modules", get(rest_modules))
        .route("/v1/tools", get(rest_tools))
        .route("/v1/tools/{name}", post(rest_tool));

    let mut protected = Router::new()
        .route_service(cfg.mcp_path.as_str(), mcp_service)
        .merge(tool_routes);
    // One scoped MCP endpoint per enabled module: `/mcp/<module>` serves only that
    // module's tools, so a gateway can federate a small surface (and its model pays for
    // only that surface).
    for m in cfg
        .modules
        .iter()
        .copied()
        .filter(|m| *m != modules::Module::Vault)
    {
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

    // Root-bound users get their own MCP routes. Route changes require a restart;
    // legacy users without root_url keep the routes above unchanged.
    let root_urls = server
        .registry
        .snapshot()
        .await
        .into_iter()
        .filter_map(|u| {
            if u.root_url.is_empty() {
                None
            } else {
                Some(u.root_url)
            }
        })
        .collect::<Vec<_>>();
    let mcp_prefix = format!("{}/", cfg.mcp_path);
    let mut reserved = std::collections::HashSet::new();
    for m in cfg
        .modules
        .iter()
        .copied()
        .filter(|m| *m != modules::Module::Vault)
    {
        reserved.insert(format!("{}/{}", cfg.mcp_path, m.name()));
    }
    for root_url in root_urls {
        if !root_url.starts_with(&mcp_prefix) {
            return Err(anyhow::anyhow!(
                "user root URL {root_url} is outside MCP path {}",
                cfg.mcp_path
            ));
        }
        if reserved
            .iter()
            .any(|existing| root_urls_overlap(&root_url, existing))
        {
            return Err(anyhow::anyhow!(
                "user root URL {root_url} overlaps an existing MCP route"
            ));
        }
        let scoped = {
            let mut s = server.clone();
            s.scope = None;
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
        protected = protected.route_service(&root_url, svc.clone());
        protected = protected.route_service(&format!("{root_url}/{{*path}}"), svc);
        reserved.insert(root_url);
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
    tracing::info!("rustymind listening on {addr}{}", cfg.mcp_path);
    tracing::info!("running as {}", config::runtime_info());
    // Graceful shutdown: docker stop sends SIGTERM - stop accepting, let
    // in-flight requests finish within the grace period, then exit. Background
    // tasks (indexer, kb mirror) are idempotent and resume on the next start.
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

    #[test]
    fn root_paths_are_isolated_without_blocking_legacy_routes() {
        assert!(root_path_allowed("/mcp/alice", "/mcp/alice", "/mcp"));
        assert!(root_path_allowed(
            "/mcp/alice",
            "/mcp/alice/kb-read",
            "/mcp"
        ));
        assert!(!root_path_allowed("/mcp/alice", "/mcp/bob", "/mcp"));
        assert!(!root_path_allowed("/mcp/alice", "/mcp", "/mcp"));
        assert!(root_path_allowed("", "/mcp", "/mcp"));
        assert!(root_path_allowed("/mcp/alice", "/v1/me", "/mcp"));
        assert!(root_path_allowed("/mcp/alice", "/mcpfoo", "/mcp"));
        assert!(!root_path_allowed(
            "/mcp/alice",
            "/mcp/alice/../bob",
            "/mcp"
        ));
        assert!(!root_path_allowed(
            "/mcp/alice",
            "/mcp/alice//kb-read",
            "/mcp"
        ));
        assert!(!root_path_allowed(
            "/mcp/alice",
            "/mcp/alice/%2e%2e/bob",
            "/mcp"
        ));
    }
}
