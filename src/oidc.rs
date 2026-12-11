//! OpenID Connect login for the web GUI, plus the building blocks around it: signed session
//! cookies, step-up for risky actions and a limiter for failed authentication.
//!
//! The flow is the authorization code flow with PKCE (S256), `state` and `nonce`. The ID token
//! is verified against the issuer's JWKS (RS256, ES256 or PS256) for issuer, audience, expiry and
//! nonce. An identity is never created from a login: it must match an entry of the users
//! registry (`oidc` list: `sub:<subject>` or `email:<address>`, the latter only when the IdP
//! says the address is verified). The session then acts as that registry user, exactly like its
//! token would; API clients keep using tokens.
//!
//! Cookies are HMAC-signed with `SESSION_SECRET` (random per start when unset, so sessions end
//! with a restart). The session cookie is HttpOnly, SameSite=Lax and Secure behind HTTPS;
//! state-changing requests made with it must carry the session's CSRF value in a header. A
//! session works on `/v1/*` and `/ui` only, never on the MCP endpoints.
//!
//! The pure parts are free functions with unit tests; the network parts (`Oidc`) only fetch the
//! discovery document, the JWKS and the token.

use crate::config::Live;
use crate::identity::UserEntry;
use base64::Engine;
use hmac::{Hmac, Mac};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// REST tools a cookie session may only call shortly after it authenticated: they reveal
/// secret values, change who may read them, or mint access. Token clients are not affected.
pub const STEPUP_TOOLS: &[&str] = &[
    "vault_get",
    "vault_put",
    "vault_delete",
    "vault_restore",
    "vault_grant",
    "vault_revoke",
    "vault_rewrap",
    "vault_mirror",
    "kb_mirror",
    "admin_user_set",
    "admin_user_rotate",
    "admin_user_delete",
    "admin_setting_set",
    "admin_setting_unset",
    "admin_elevate",
];

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_url: String,
    pub scopes: Vec<String>,
    /// Accept an ID token only when its `amr` contains one of these (empty = no check).
    pub require_amr: Vec<String>,
    /// Accept an ID token only when its `acr` is one of these (empty = no check).
    pub require_acr: Vec<String>,
    pub session_secs: u64,
    pub idle_secs: u64,
    /// A session may call a STEPUP tool only this long after it authenticated (0 = always).
    pub stepup_secs: u64,
    /// Allow an `http://` issuer that is not localhost (test identity providers only).
    pub allow_insecure_issuer: bool,
    /// Ask the provider to authenticate the person again at every sign-in (`prompt=login`,
    /// `max_age=0`), even when the browser has a single-sign-on session there. Needed when the
    /// provider's login flow for this client is what enforces the second factor.
    pub force_login: bool,
}

impl OidcSettings {
    pub fn cookie_secure(&self) -> bool {
        self.redirect_url.starts_with("https://")
    }
}

// --- signed cookies ---------------------------------------------------------------------

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

pub fn random_token(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    b64().encode(buf)
}

/// `base64url(payload).base64url(hmac)`.
pub fn sign(key: &[u8], payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(payload);
    format!(
        "{}.{}",
        b64().encode(payload),
        b64().encode(mac.finalize().into_bytes())
    )
}

/// The payload of a value produced by `sign`, or None when it was not signed with `key`.
pub fn unsign(key: &[u8], value: &str) -> Option<Vec<u8>> {
    let (p, s) = value.split_once('.')?;
    let payload = b64().decode(p).ok()?;
    let given = b64().decode(s).ok()?;
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(&payload);
    let expected = mac.finalize().into_bytes();
    if bool::from(expected.as_slice().ct_eq(&given)) {
        Some(payload)
    } else {
        None
    }
}

/// One cookie's value out of a `Cookie` header.
pub fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

pub fn set_cookie(name: &str, value: &str, max_age: u64, secure: bool) -> String {
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie(name: &str, secure: bool) -> String {
    set_cookie(name, "", 0, secure)
}

/// Cookie names: the `__Host-` prefix makes browsers refuse a cookie that is not Secure, has a
/// Domain or a Path other than `/`, so it is used whenever HTTPS is in play.
pub fn session_cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-rm_session"
    } else {
        "rm_session"
    }
}

pub fn login_cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-rm_login"
    } else {
        "rm_login"
    }
}

// --- sessions ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Session {
    pub user: String,
    pub iat: u64,
    /// When the user last authenticated at the IdP (the ID token's auth_time, else login time).
    pub auth_time: u64,
    /// Last request, for the idle timeout.
    pub last: u64,
    /// Sent by the GUI in `X-RM-CSRF` on every state-changing request.
    pub csrf: String,
}

impl Session {
    pub fn new(user: &str, auth_time: u64, now: u64) -> Session {
        Session {
            user: user.to_string(),
            iat: now,
            auth_time,
            last: now,
            csrf: random_token(24),
        }
    }

    pub fn alive(&self, now: u64, s: &OidcSettings) -> bool {
        now < self.iat.saturating_add(s.session_secs) && now < self.last.saturating_add(s.idle_secs)
    }

    pub fn stepup_ok(&self, now: u64, s: &OidcSettings) -> bool {
        s.stepup_secs == 0 || now <= self.auth_time.saturating_add(s.stepup_secs)
    }

    pub fn encode(&self, key: &[u8]) -> String {
        sign(key, &serde_json::to_vec(self).unwrap_or_default())
    }

    pub fn decode(key: &[u8], value: &str) -> Option<Session> {
        serde_json::from_slice(&unsign(key, value)?).ok()
    }
}

/// Does a cookie-authenticated request to this REST path need a recent authentication?
pub fn needs_stepup(path: &str) -> bool {
    if path.starts_with("/v1/vault/") {
        return true;
    }
    path.strip_prefix("/v1/tools/")
        .is_some_and(|t| STEPUP_TOOLS.contains(&t))
}

// --- login state, PKCE ------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginState {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub ret: String,
    pub reauth: bool,
    pub exp: u64,
}

pub fn pkce_challenge(verifier: &str) -> String {
    b64().encode(Sha256::digest(verifier.as_bytes()))
}

/// Where to send the browser after login: a same-origin path only (no `//host`, no scheme).
pub fn safe_return_path(p: &str) -> String {
    let ok = p.starts_with('/')
        && !p.starts_with("//")
        && !p.contains('\\')
        && !p.contains("://")
        && !p.chars().any(|c| c.is_control())
        && p.len() <= 200;
    if ok {
        p.to_string()
    } else {
        "/ui/".to_string()
    }
}

// --- ID token ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct IdClaims {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub auth_time: Option<u64>,
    pub amr: Vec<String>,
    pub acr: Option<String>,
}

const ALLOWED_ALGS: &[Algorithm] = &[Algorithm::RS256, Algorithm::ES256, Algorithm::PS256];

/// Verify signature, issuer, audience, expiry and nonce of an ID token.
pub fn verify_id_token(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
    client_id: &str,
    nonce: &str,
) -> Result<IdClaims, String> {
    let header = jsonwebtoken::decode_header(token).map_err(|e| format!("ID token header: {e}"))?;
    if !ALLOWED_ALGS.contains(&header.alg) {
        return Err(format!(
            "ID token algorithm {:?} is not accepted",
            header.alg
        ));
    }
    let jwk = match &header.kid {
        Some(kid) => jwks.find(kid),
        None if jwks.keys.len() == 1 => jwks.keys.first(),
        None => None,
    }
    .ok_or("no key in the issuer's JWKS matches the ID token")?;
    let key = DecodingKey::from_jwk(jwk).map_err(|e| format!("JWKS key: {e}"))?;
    let mut v = Validation::new(header.alg);
    v.set_issuer(&[issuer]);
    v.set_audience(&[client_id]);
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    v.leeway = 60;
    let data = jsonwebtoken::decode::<serde_json::Value>(token, &key, &v)
        .map_err(|e| format!("ID token: {e}"))?;
    let c = data.claims;
    if c["nonce"].as_str() != Some(nonce) {
        return Err("ID token nonce does not match this login".into());
    }
    let list = |k: &str| -> Vec<String> {
        c[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(IdClaims {
        sub: c["sub"].as_str().unwrap_or_default().to_string(),
        email: c["email"].as_str().map(str::to_string),
        email_verified: c["email_verified"].as_bool().unwrap_or(false),
        auth_time: c["auth_time"].as_u64(),
        amr: list("amr"),
        acr: c["acr"].as_str().map(str::to_string),
    })
}

/// Optional assurance check: the IdP must have said the login used the required methods.
pub fn check_assurance(s: &OidcSettings, c: &IdClaims) -> Result<(), String> {
    if !s.require_amr.is_empty() && !c.amr.iter().any(|a| s.require_amr.contains(a)) {
        return Err(format!(
            "the login did not use a required method (amr must contain one of: {})",
            s.require_amr.join(", ")
        ));
    }
    if !s.require_acr.is_empty() && !c.acr.as_ref().is_some_and(|a| s.require_acr.contains(a)) {
        return Err(format!(
            "the login did not reach a required assurance level (acr must be one of: {})",
            s.require_acr.join(", ")
        ));
    }
    Ok(())
}

/// The registry user an identity is mapped to. `sub:<subject>` matches exactly;
/// `email:<address>` matches case-insensitively and only when the IdP verified the address.
pub fn map_identity(users: &[UserEntry], c: &IdClaims) -> Result<String, String> {
    let mut hits: Vec<&str> = Vec::new();
    for u in users {
        let matched = u.oidc.iter().any(|m| match m.split_once(':') {
            Some(("sub", v)) => !c.sub.is_empty() && v == c.sub,
            Some(("email", v)) => {
                c.email_verified
                    && c.email
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case(v.trim()))
            }
            _ => false,
        });
        if matched && !hits.contains(&u.name.as_str()) {
            hits.push(&u.name);
        }
    }
    match hits.as_slice() {
        [one] => Ok((*one).to_string()),
        [] => Err("no registry user is mapped to this identity".into()),
        _ => Err("this identity is mapped to more than one user".into()),
    }
}

/// Registry mapping entries must be `sub:<x>` or `email:<x>`.
pub fn valid_mapping(m: &str) -> bool {
    matches!(m.split_once(':'), Some(("sub" | "email", v)) if !v.trim().is_empty() && v.len() <= 256)
}

// --- failed-authentication limiter --------------------------------------------------------

/// Counts failed authentications per key (the client address) in a sliding window; at the
/// limit the key is blocked until its oldest failure leaves the window. The limit and the
/// window are read from the live settings at every call, so an edit applies at once.
pub struct AuthLimiter {
    live: Live,
    fails: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl AuthLimiter {
    pub fn new(live: Live) -> Self {
        AuthLimiter {
            live,
            fails: Mutex::new(HashMap::new()),
        }
    }

    fn limits(&self) -> (usize, Duration) {
        let l = self.live.get();
        (
            l.auth_fail_limit,
            Duration::from_secs(l.auth_fail_window_secs),
        )
    }

    /// Seconds until the key may try again, when it is blocked.
    pub fn blocked(&self, key: &str) -> Option<u64> {
        self.blocked_at(key, Instant::now())
    }

    pub fn record(&self, key: &str) {
        self.record_at(key, Instant::now());
    }

    pub fn blocked_at(&self, key: &str, now: Instant) -> Option<u64> {
        let (limit, window) = self.limits();
        if limit == 0 {
            return None;
        }
        let mut map = self.fails.lock().unwrap();
        let q = map.get_mut(key)?;
        while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
            q.pop_front();
        }
        if q.len() >= limit {
            let oldest = *q.front()?;
            Some(window.saturating_sub(now.duration_since(oldest)).as_secs() + 1)
        } else {
            None
        }
    }

    pub fn record_at(&self, key: &str, now: Instant) {
        let (limit, window) = self.limits();
        if limit == 0 {
            return;
        }
        let mut map = self.fails.lock().unwrap();
        if map.len() > 10_000 {
            map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < window));
        }
        map.entry(key.to_string()).or_default().push_back(now);
    }
}

// --- the network side -------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// The OpenID Connect client. It always exists; whether sign-in is on is a live setting, so it
/// can be switched on, off or reconfigured without a restart.
pub struct Oidc {
    live: Live,
    key: Vec<u8>,
    http: reqwest::Client,
    /// Cached discovery document, with the issuer it was fetched for.
    discovery: tokio::sync::Mutex<Option<(String, Discovery, Instant)>>,
    /// Cached key set, with the URL it was fetched from.
    jwks: tokio::sync::Mutex<Option<(String, JwkSet, Instant)>>,
}

/// The sign-in settings captured for one request, with the client that serves them.
pub struct Active {
    oidc: std::sync::Arc<Oidc>,
    pub settings: OidcSettings,
}

impl std::ops::Deref for Active {
    type Target = Oidc;
    fn deref(&self) -> &Oidc {
        &self.oidc
    }
}

impl Active {
    pub async fn login_redirect(
        &self,
        ret: &str,
        reauth: bool,
    ) -> Result<(String, String), String> {
        self.oidc.login_redirect(&self.settings, ret, reauth).await
    }

    pub async fn callback(
        &self,
        code: &str,
        state: &str,
        login_cookie: Option<&str>,
    ) -> Result<(IdClaims, LoginState), String> {
        self.oidc
            .callback(&self.settings, code, state, login_cookie)
            .await
    }
}

const META_TTL: Duration = Duration::from_secs(3600);
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(30);

impl Oidc {
    pub fn new(live: Live, session_secret: Option<String>) -> Oidc {
        let key = match session_secret {
            Some(s) if !s.is_empty() => s.into_bytes(),
            _ => random_token(32).into_bytes(),
        };
        Oidc {
            live,
            key,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .expect("reqwest client"),
            discovery: tokio::sync::Mutex::new(None),
            jwks: tokio::sync::Mutex::new(None),
        }
    }

    /// The sign-in settings in effect now, with the client, or None when sign-in is off.
    pub fn active(self: &std::sync::Arc<Self>) -> Option<Active> {
        self.settings().map(|settings| Active {
            oidc: self.clone(),
            settings,
        })
    }

    /// The sign-in settings in effect now, or None when sign-in is off.
    pub fn settings(&self) -> Option<OidcSettings> {
        self.live.get().oidc.clone()
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn secure(&self) -> bool {
        self.settings().is_some_and(|s| s.cookie_secure())
    }

    async fn discovery(&self, s: &OidcSettings) -> Result<Discovery, String> {
        let mut g = self.discovery.lock().await;
        if let Some((issuer, d, at)) = g.as_ref() {
            if issuer == &s.issuer && at.elapsed() < META_TTL {
                return Ok(d.clone());
            }
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            s.issuer.trim_end_matches('/')
        );
        let d: Discovery = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("discovery {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("discovery {url}: {e}"))?
            .json()
            .await
            .map_err(|e| format!("discovery document: {e}"))?;
        if d.issuer.trim_end_matches('/') != s.issuer.trim_end_matches('/') {
            return Err("the discovery document names a different issuer".into());
        }
        *g = Some((s.issuer.clone(), d.clone(), Instant::now()));
        Ok(d)
    }

    async fn jwks(&self, d: &Discovery, force: bool) -> Result<JwkSet, String> {
        let mut g = self.jwks.lock().await;
        if let Some((uri, set, at)) = g.as_ref() {
            let age = at.elapsed();
            if uri == &d.jwks_uri
                && ((!force && age < META_TTL) || (force && age < JWKS_MIN_REFRESH))
            {
                return Ok(set.clone());
            }
        }
        let set: JwkSet = self
            .http
            .get(&d.jwks_uri)
            .send()
            .await
            .map_err(|e| format!("JWKS: {e}"))?
            .error_for_status()
            .map_err(|e| format!("JWKS: {e}"))?
            .json()
            .await
            .map_err(|e| format!("JWKS document: {e}"))?;
        *g = Some((d.jwks_uri.clone(), set.clone(), Instant::now()));
        Ok(set)
    }

    /// The IdP URL to send the browser to, and the Set-Cookie that remembers the login.
    pub async fn login_redirect(
        &self,
        s: &OidcSettings,
        ret: &str,
        reauth: bool,
    ) -> Result<(String, String), String> {
        let reauth = reauth || s.force_login;
        let d = self.discovery(s).await?;
        let st = LoginState {
            state: random_token(24),
            nonce: random_token(24),
            verifier: random_token(48),
            ret: safe_return_path(ret),
            reauth,
            exp: now_secs() + 600,
        };
        let mut url = reqwest::Url::parse(&d.authorization_endpoint)
            .map_err(|e| format!("authorization endpoint: {e}"))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &s.client_id)
                .append_pair("redirect_uri", &s.redirect_url)
                .append_pair("scope", &s.scopes.join(" "))
                .append_pair("state", &st.state)
                .append_pair("nonce", &st.nonce)
                .append_pair("code_challenge", &pkce_challenge(&st.verifier))
                .append_pair("code_challenge_method", "S256");
            if reauth {
                q.append_pair("prompt", "login").append_pair("max_age", "0");
            }
        }
        let cookie = set_cookie(
            login_cookie_name(s.cookie_secure()),
            &sign(&self.key, &serde_json::to_vec(&st).unwrap_or_default()),
            600,
            s.cookie_secure(),
        );
        Ok((url.to_string(), cookie))
    }

    /// Finish a login: check state, exchange the code, verify the ID token, check assurance.
    pub async fn callback(
        &self,
        s: &OidcSettings,
        code: &str,
        state: &str,
        login_cookie: Option<&str>,
    ) -> Result<(IdClaims, LoginState), String> {
        let st: LoginState = login_cookie
            .and_then(|v| unsign(&self.key, v))
            .and_then(|p| serde_json::from_slice(&p).ok())
            .ok_or("the login was not started here (missing or tampered login cookie)")?;
        if now_secs() > st.exp {
            return Err("the login took too long; start again".into());
        }
        if !bool::from(st.state.as_bytes().ct_eq(state.as_bytes())) {
            return Err("state does not match this login".into());
        }
        let d = self.discovery(s).await?;
        // Built in its own scope: the serializer is not `Send` and must not live across an await.
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("redirect_uri", &s.redirect_url)
                .append_pair("client_id", &s.client_id)
                .append_pair("code_verifier", &st.verifier);
            if let Some(secret) = &s.client_secret {
                form.append_pair("client_secret", secret);
            }
            form.finish()
        };
        let resp = self
            .http
            .post(&d.token_endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("token request: {e}"))?;
        let status = resp.status();
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("token response: {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "the identity provider refused the code ({})",
                body["error"].as_str().unwrap_or("error")
            ));
        }
        let id_token = body["id_token"]
            .as_str()
            .ok_or("the token response has no id_token")?;
        let mut jwks = self.jwks(&d, false).await?;
        let claims = match verify_id_token(id_token, &jwks, &s.issuer, &s.client_id, &st.nonce) {
            Ok(c) => c,
            Err(first) => {
                // A rotated signing key: refetch once (rate limited) before giving up.
                jwks = self.jwks(&d, true).await?;
                verify_id_token(id_token, &jwks, &s.issuer, &s.client_id, &st.nonce)
                    .map_err(|_| first)?
            }
        };
        check_assurance(s, &claims)?;
        Ok((claims, st))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    fn settings() -> OidcSettings {
        OidcSettings {
            issuer: "https://idp.example.com/realms/main".into(),
            client_id: "rustymind".into(),
            redirect_url: "https://kb.example.com/auth/callback".into(),
            scopes: vec!["openid".into(), "email".into()],
            session_secs: 28800,
            idle_secs: 1800,
            stepup_secs: 600,
            ..Default::default()
        }
    }

    /// An ES256 key generated for the test (no key material lives in the repository) and the
    /// JWKS that publishes it.
    fn keypair() -> (Vec<u8>, JwkSet) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pubkey = kp.public_key().as_ref();
        let (x, y) = (b64().encode(&pubkey[1..33]), b64().encode(&pubkey[33..65]));
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({"keys": [
            {"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig", "x": x, "y": y}
        ]}))
        .unwrap();
        (pkcs8.as_ref().to_vec(), jwks)
    }

    fn token(pkcs8: &[u8], claims: serde_json::Value) -> String {
        let mut h = jsonwebtoken::Header::new(Algorithm::ES256);
        h.kid = Some("k1".into());
        jsonwebtoken::encode(&h, &claims, &jsonwebtoken::EncodingKey::from_ec_der(pkcs8)).unwrap()
    }

    fn claims(extra: serde_json::Value) -> serde_json::Value {
        let mut c = serde_json::json!({
            "iss": "https://idp.example.com/realms/main", "aud": "rustymind", "sub": "abc-123",
            "exp": now_secs() + 300, "nonce": "n1", "email": "Anna@Example.com", "email_verified": true,
        });
        for (k, v) in extra.as_object().cloned().unwrap_or_default() {
            c[k] = v;
        }
        c
    }

    #[test]
    fn cookies_are_signed_and_tampering_is_detected() {
        let v = sign(b"key-one", b"hello");
        assert_eq!(unsign(b"key-one", &v).unwrap(), b"hello");
        assert!(unsign(b"key-two", &v).is_none(), "another key");
        let (p, s) = v.split_once('.').unwrap();
        let forged = format!("{}.{s}", b64().encode(b"hellO"));
        assert!(unsign(b"key-one", &forged).is_none(), "changed payload");
        assert!(unsign(b"key-one", p).is_none(), "no signature");
        assert!(unsign(b"key-one", "garbage").is_none());
        assert_eq!(
            cookie_value("a=1; rm_session=xyz; b=2", "rm_session"),
            Some("xyz")
        );
        assert_eq!(cookie_value("a=1", "rm_session"), None);
    }

    #[test]
    fn cookie_attributes() {
        let c = set_cookie("__Host-rm_session", "v", 60, true);
        assert!(
            c.contains("HttpOnly")
                && c.contains("SameSite=Lax")
                && c.contains("Secure")
                && c.contains("Path=/")
        );
        assert!(!set_cookie("rm_session", "v", 60, false).contains("Secure"));
        assert!(clear_cookie("x", true).contains("Max-Age=0"));
        assert_eq!(session_cookie_name(true), "__Host-rm_session");
    }

    #[test]
    fn sessions_expire_by_age_and_idleness_and_step_up_is_a_separate_window() {
        let s = settings();
        let sess = Session::new("anna", 1000, 1000);
        assert!(sess.alive(1000 + 1799, &s));
        assert!(!sess.alive(1000 + 1800, &s), "idle timeout");
        let mut busy = sess.clone();
        busy.last = 1000 + 28000;
        assert!(busy.alive(1000 + 28799, &s));
        assert!(!busy.alive(1000 + 28800, &s), "absolute lifetime");
        assert!(sess.stepup_ok(1600, &s));
        assert!(!sess.stepup_ok(1601, &s), "step-up window");
        let always = OidcSettings {
            stepup_secs: 0,
            ..s
        };
        assert!(sess.stepup_ok(999_999, &always), "0 disables step-up");
        let key = b"k";
        assert_eq!(Session::decode(key, &sess.encode(key)).unwrap(), sess);
        assert!(Session::decode(b"other", &sess.encode(key)).is_none());
    }

    #[test]
    fn risky_paths_need_a_recent_login_and_every_listed_tool_exists() {
        assert!(needs_stepup("/v1/tools/vault_get"));
        assert!(needs_stepup("/v1/tools/admin_user_rotate"));
        assert!(needs_stepup("/v1/vault/entries"));
        assert!(!needs_stepup("/v1/tools/semantic_search"));
        assert!(!needs_stepup("/v1/tools/vault_list"));
        assert!(!needs_stepup("/v1/me"));
        for t in STEPUP_TOOLS {
            assert!(crate::modules::module_of(t).is_some(), "{t} is not a tool");
        }
    }

    #[test]
    fn return_paths_stay_on_this_site() {
        assert_eq!(safe_return_path("/ui/#vault"), "/ui/#vault");
        for bad in [
            "//evil.example.com",
            "https://evil.example.com/",
            "ui",
            "/a\\b",
            "/x://y",
            "/a\nb",
        ] {
            assert_eq!(safe_return_path(bad), "/ui/", "{bad:?}");
        }
    }

    #[test]
    fn pkce_challenge_matches_the_rfc_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_valid_id_token_is_accepted_and_each_check_can_reject_it() {
        let (pkcs8, jwks) = keypair();
        let iss = "https://idp.example.com/realms/main";
        let good = token(&pkcs8, claims(serde_json::json!({})));
        let c = verify_id_token(&good, &jwks, iss, "rustymind", "n1").unwrap();
        assert_eq!(c.sub, "abc-123");
        assert!(c.email_verified);
        // wrong nonce, issuer, audience, expired, unknown key, another signer
        assert!(verify_id_token(&good, &jwks, iss, "rustymind", "other").is_err());
        assert!(
            verify_id_token(&good, &jwks, "https://evil.example.com", "rustymind", "n1").is_err()
        );
        assert!(verify_id_token(&good, &jwks, iss, "someone-else", "n1").is_err());
        let old = token(
            &pkcs8,
            claims(serde_json::json!({"exp": now_secs() - 3600})),
        );
        assert!(verify_id_token(&old, &jwks, iss, "rustymind", "n1").is_err());
        let (other_key, _) = keypair();
        let forged = token(&other_key, claims(serde_json::json!({})));
        assert!(
            verify_id_token(&forged, &jwks, iss, "rustymind", "n1").is_err(),
            "signed by a key the issuer does not publish"
        );
        // alg=none and HS256 are never accepted
        let hs = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &claims(serde_json::json!({})),
            &jsonwebtoken::EncodingKey::from_secret(b"x"),
        )
        .unwrap();
        assert!(verify_id_token(&hs, &jwks, iss, "rustymind", "n1")
            .unwrap_err()
            .contains("not accepted"));
    }

    #[test]
    fn assurance_requirements() {
        let c = IdClaims {
            amr: vec!["pwd".into(), "otp".into()],
            acr: Some("2".into()),
            ..Default::default()
        };
        assert!(check_assurance(&settings(), &c).is_ok(), "no requirement");
        let need_otp = OidcSettings {
            require_amr: vec!["otp".into(), "mfa".into()],
            ..settings()
        };
        assert!(check_assurance(&need_otp, &c).is_ok());
        assert!(check_assurance(
            &need_otp,
            &IdClaims {
                amr: vec!["pwd".into()],
                ..Default::default()
            }
        )
        .unwrap_err()
        .contains("amr"));
        let need_acr = OidcSettings {
            require_acr: vec!["3".into()],
            ..settings()
        };
        assert!(check_assurance(&need_acr, &c).unwrap_err().contains("acr"));
    }

    fn user(name: &str, oidc: &[&str]) -> UserEntry {
        UserEntry {
            name: name.into(),
            token: "t".into(),
            collections: vec![],
            write_repos: vec![],
            admin: false,
            modules: vec![],
            bundles: vec![],
            oidc: oidc.iter().map(|s| s.to_string()).collect(),
            operator: false,
            host: String::new(),
        }
    }

    #[test]
    fn identities_map_to_exactly_one_registry_user() {
        let users = vec![
            user("anna", &["sub:abc-123"]),
            user("ben", &["email:Ben@Example.com"]),
            user("agent", &[]),
        ];
        let c = IdClaims {
            sub: "abc-123".into(),
            ..Default::default()
        };
        assert_eq!(map_identity(&users, &c).unwrap(), "anna");
        let t = IdClaims {
            sub: "zzz".into(),
            email: Some("ben@example.com".into()),
            email_verified: true,
            ..Default::default()
        };
        assert_eq!(
            map_identity(&users, &t).unwrap(),
            "ben",
            "e-mail matches case-insensitively"
        );
        let unverified = IdClaims {
            email_verified: false,
            ..t.clone()
        };
        assert!(
            map_identity(&users, &unverified).is_err(),
            "an unverified e-mail never maps"
        );
        let stranger = IdClaims {
            sub: "nope".into(),
            ..Default::default()
        };
        assert!(map_identity(&users, &stranger)
            .unwrap_err()
            .contains("no registry user"));
        let both = vec![user("a", &["sub:s1"]), user("b", &["sub:s1"])];
        assert!(map_identity(
            &both,
            &IdClaims {
                sub: "s1".into(),
                ..Default::default()
            }
        )
        .unwrap_err()
        .contains("more than one"));
        assert!(
            map_identity(&users, &IdClaims::default()).is_err(),
            "an empty sub never matches"
        );
        assert!(
            valid_mapping("sub:x")
                && valid_mapping("email:a@example.com")
                && !valid_mapping("name:x")
                && !valid_mapping("sub:")
                && !valid_mapping("x")
        );
    }

    #[test]
    fn the_limiter_blocks_after_the_limit_and_forgets_after_the_window() {
        let live = |limit: usize| {
            Live::new(crate::config::LiveSettings {
                auth_fail_limit: limit,
                auth_fail_window_secs: 60,
                ..Default::default()
            })
        };
        let l = AuthLimiter::new(live(3));
        let t0 = Instant::now();
        assert!(l.blocked_at("1.2.3.4", t0).is_none());
        for i in 0..3 {
            l.record_at("1.2.3.4", t0 + Duration::from_secs(i));
        }
        let wait = l
            .blocked_at("1.2.3.4", t0 + Duration::from_secs(10))
            .unwrap();
        assert!((49..=52).contains(&wait), "{wait}");
        assert!(
            l.blocked_at("5.6.7.8", t0 + Duration::from_secs(10))
                .is_none(),
            "per address"
        );
        assert!(
            l.blocked_at("1.2.3.4", t0 + Duration::from_secs(59))
                .is_some(),
            "still inside the window"
        );
        assert!(
            l.blocked_at("1.2.3.4", t0 + Duration::from_secs(60))
                .is_none(),
            "the first failure left the window"
        );
        assert!(
            AuthLimiter::new(live(0)).blocked_at("x", t0).is_none(),
            "0 disables the limiter"
        );
        // the limit is read live: raising it unblocks at once
        let cell = live(3);
        let l2 = AuthLimiter::new(cell.clone());
        for i in 0..3 {
            l2.record_at("a", t0 + Duration::from_secs(i));
        }
        assert!(l2.blocked_at("a", t0 + Duration::from_secs(5)).is_some());
        cell.set(crate::config::LiveSettings {
            auth_fail_limit: 10,
            auth_fail_window_secs: 60,
            ..Default::default()
        });
        assert!(
            l2.blocked_at("a", t0 + Duration::from_secs(5)).is_none(),
            "a live edit applies at once"
        );
    }
}
