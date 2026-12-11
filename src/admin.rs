//! The admin module: manage users and tokens, read the audit log and the effective
//! configuration. Lives in its own router (`admin_tool_router`) and is merged into the
//! server's tool set, which is what makes the tool surface modular.
//!
//! Every tool here is admin-only (enforced by the module gate in `mcp.rs` before the
//! call, and again below) and works on the users registry file, so the file must be
//! writable. A read-only mount (the quickstart default) turns every mutation into a
//! clear error instead of a silent no-op.

use crate::identity::{generate_token, Principal, UserSpec};
use crate::mcp::{error_json, principal_of, RustyMind};
use axum::http::request::Parts;
use rmcp::handler::server::tool::Extension as McpExtension;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::{tool, tool_router};
use serde_json::json;

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct UserSetParams {
    /// User name: 1-64 characters of letters, digits, '.', '_' or '-'.
    pub name: String,
    /// Make the user an admin (full read scope, vault grants, admin tools).
    #[serde(default)]
    pub admin: Option<bool>,
    /// Read scope: repositories the user may search and read. Empty list = all.
    #[serde(default)]
    pub collections: Option<Vec<String>>,
    /// Write scope for the knowledge-base write tools. Empty list = none.
    #[serde(default)]
    pub write_repos: Option<Vec<String>>,
    /// Modules the user may use (kb-read, kb-write, vault, mirror, admin). Empty list = all enabled.
    #[serde(default)]
    pub modules: Option<Vec<String>>,
    /// File bundles of the dist module the user may sync. Empty list = all configured bundles.
    #[serde(default)]
    pub bundles: Option<Vec<String>>,
    /// OIDC identities that may sign in as this user: `sub:<subject>` or `email:<address>`.
    #[serde(default)]
    pub oidc: Option<Vec<String>>,
    /// Make the user an operator: it may use the admin module's operational tools, and with
    /// ADMIN_REQUIRE_SESSION it can change things only while it holds an elevation.
    #[serde(default)]
    pub operator: Option<bool>,
    /// The host this user's token belongs to (for example `laptop`): it selects the host note
    /// that `rules_get` returns with the shared rules. Empty text removes the binding.
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct ElevateParams {
    /// The operator (or admin) user who may change things through the admin module for a while.
    pub user: String,
    /// How long, in minutes (1 to 720).
    pub minutes: u64,
    /// Why (shown in the audit log and the elevation list).
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct ElevateEndParams {
    /// Whose elevation to end. Leave out to end your own.
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct UserNameParams {
    /// The user's name.
    pub name: String,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct AuditParams {
    /// Maximum rows (default 50, at most 500).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Only rows of this user.
    #[serde(default)]
    pub principal: Option<String>,
    /// Only this action (put, get, delete, grant, user-set, ...).
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SettingSetParams {
    /// The setting's name, as listed by admin_settings (for example WRITE_REPOS).
    pub key: String,
    /// The new value: text as you would type it (lists comma separated, true/false, whole numbers)
    /// or an already typed JSON value. An empty text for a list means an empty list.
    pub value: serde_json::Value,
}

#[derive(Debug, serde::Deserialize, rmcp::schemars::JsonSchema)]
pub struct SettingKeyParams {
    /// The setting's name, as listed by admin_settings.
    pub key: String,
}

/// Who is making the change, for the lock-out check.
struct Requester {
    host: Option<String>,
    peer: Option<std::net::IpAddr>,
    forwarded_for: Option<String>,
    via_session: bool,
    /// The change is made with a limited power (an elevation); it can never touch the settings
    /// that decide who gets in, so the session rule below cannot be what it is changing.
    limited: bool,
}

impl Requester {
    fn of(parts: &Parts, power: Power) -> Requester {
        let ctx = parts
            .extensions
            .get::<crate::modules::AccessCtx>()
            .cloned()
            .unwrap_or_default();
        Requester {
            host: parts
                .headers
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            peer: ctx.peer,
            forwarded_for: ctx.forwarded_for,
            via_session: ctx.via_session,
            limited: power == Power::Limited,
        }
    }
}

/// A change must not take away the access of the one making it: after it, the admin module
/// still has to be served to this host and this address, and `ADMIN_REQUIRE_SESSION` may only
/// be switched on from a signed-in session (on a server where sign-in is configured).
fn lockout_check(who: Requester) -> impl Fn(&crate::config::LiveSettings) -> Result<(), String> {
    move |l| {
        let hosts = if l.admin_hosts.is_empty() {
            &l.vault_hosts
        } else {
            &l.admin_hosts
        };
        if let Some(h) = &who.host {
            if !hosts.is_empty() && !crate::config::host_matches(h, hosts) {
                return Err(format!(
                    "this would lock you out: the admin module would no longer be served on {h}. Add it to the host list, or clear the list"
                ));
            }
        }
        // Your address as it would be seen after the change (a new TRUSTED_PROXIES list can
        // change which X-Forwarded-For you are attributed).
        let ip =
            crate::cidr::client_address(who.peer, who.forwarded_for.as_deref(), &l.trusted_proxies);
        if !l.admin_cidrs.is_empty()
            && !ip.is_some_and(|ip| crate::cidr::any_contains(&l.admin_cidrs, ip))
        {
            return Err(format!(
                "this would lock you out: your address ({}) would not be in ADMIN_ALLOWED_CIDRS",
                ip.map(|i| i.to_string())
                    .unwrap_or_else(|| "unknown".into())
            ));
        }
        if l.admin_require_session && !who.limited && !(who.via_session && l.oidc.is_some()) {
            return Err("ADMIN_REQUIRE_SESSION can only be switched on from a signed-in session, on a server where OpenID Connect sign-in is configured; otherwise nobody could administer it".into());
        }
        Ok(())
    }
}

/// How much an admin-module caller may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Power {
    /// An administrator (in a session when `ADMIN_REQUIRE_SESSION`): everything.
    Full,
    /// An operator, or a token holding an elevation: operations, not authority. It cannot change
    /// who is an admin or operator, OIDC mappings or the session-only settings, rotate or delete
    /// users, or grant elevations.
    Limited,
}

/// Reading: any admin or operator the module gate let through.
fn may_read(principal: &Principal) -> Result<(), String> {
    if principal.admin || principal.operator {
        Ok(())
    } else {
        Err("requires admin or operator".to_string())
    }
}

/// Changing: what the caller may do, or why nothing.
fn power(principal: &Principal, parts: &Parts, require_session: bool) -> Result<Power, String> {
    let ctx = parts
        .extensions
        .get::<crate::modules::AccessCtx>()
        .cloned()
        .unwrap_or_default();
    if principal.admin && (!require_session || ctx.via_session) {
        return Ok(Power::Full);
    }
    if !principal.admin && !principal.operator {
        return Err("requires admin or operator".to_string());
    }
    if ctx.elevated || (!require_session && !principal.admin) {
        return Ok(Power::Limited);
    }
    if principal.admin {
        Err(
            "changing things needs a signed-in session on this server (or an elevation)"
                .to_string(),
        )
    } else {
        Err("changing things needs an elevation: an administrator grants one in the web interface (admin_elevate), for a limited time".to_string())
    }
}

impl RustyMind {
    /// What this caller may change (see [`Power`]).
    fn power_of(&self, principal: &Principal, parts: &Parts) -> Result<Power, String> {
        power(
            principal,
            parts,
            self.cfg.live_settings().admin_require_session,
        )
    }

    /// Only an administrator with full power.
    fn require_full(&self, principal: &Principal, parts: &Parts) -> Result<(), String> {
        match self.power_of(principal, parts)? {
            Power::Full => Ok(()),
            Power::Limited => Err(
                "this needs an administrator in a signed-in session; an operator or an elevation is not enough"
                    .to_string(),
            ),
        }
    }
}

#[tool_router(router = admin_tool_router, vis = "pub(crate)")]
impl RustyMind {
    #[tool(
        description = "List users with their scopes, modules and a token fingerprint (never the token), and whether the registry file is writable (admin only)."
    )]
    pub(crate) async fn admin_users(&self, McpExtension(parts): McpExtension<Parts>) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = may_read(&principal) {
            return error_json(&e);
        }
        json!({
            "writable": self.registry.writable(),
            "users": self.registry.list_users().await,
        })
        .to_string()
    }

    #[tool(
        description = "Create a user or change an existing one's scopes (admin only). A new user's token is returned ONCE in this response and is not shown again. Refuses to leave the registry without an admin."
    )]
    pub(crate) async fn admin_user_set(
        &self,
        Parameters(p): Parameters<UserSetParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let power = match self.power_of(&principal, &parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if power == Power::Limited {
            if p.admin.is_some() || p.operator.is_some() || p.oidc.is_some() || p.host.is_some() {
                return error_json("an operator or an elevation cannot change the admin or operator flag, the host binding or the OIDC identities of a user; an administrator does that in a signed-in session");
            }
            let existing = self
                .registry
                .list_users()
                .await
                .into_iter()
                .find(|u| u.name == p.name);
            if existing.is_some_and(|u| u.admin || u.operator) {
                return error_json(
                    "an operator or an elevation cannot change an admin or operator user",
                );
            }
        }
        if let Some(wanted) = &p.bundles {
            let live = self.cfg.live_settings();
            if let Some(bad) = wanted
                .iter()
                .find(|b| !live.dist_bundles.iter().any(|c| &c.name == *b))
            {
                return error_json(&format!(
                    "unknown bundle {bad:?} (configured: {})",
                    live.dist_bundles
                        .iter()
                        .map(|c| c.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        let name = p.name.clone();
        let spec = UserSpec {
            name: p.name,
            admin: p.admin,
            collections: p.collections,
            write_repos: p.write_repos,
            modules: p.modules,
            bundles: p.bundles,
            oidc: p.oidc,
            operator: p.operator,
            host: p.host,
        };
        match self.registry.set_user(spec).await {
            Ok(Some(token)) => {
                self.vault
                    .audit_action(&principal.name, "user-create", &name);
                json!({"created": true, "name": name, "token": token,
                       "note": "store this token now; it cannot be shown again"})
                .to_string()
            }
            Ok(None) => {
                self.vault
                    .audit_action(&principal.name, "user-update", &name);
                json!({"created": false, "name": name}).to_string()
            }
            Err(e) => error_json(&e),
        }
    }

    #[tool(
        description = "Rotate a user's token (admin only): re-wraps every vault namespace key the user holds, swaps the token in the registry, verifies, and returns the new token ONCE. Nothing is orphaned and there is no lock-out window."
    )]
    pub(crate) async fn admin_user_rotate(
        &self,
        Parameters(p): Parameters<UserNameParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = self.require_full(&principal, &parts) {
            return error_json(&e);
        }
        if !self.registry.writable() {
            return error_json("the users registry is read-only; use tools/ops/rotate-token.py on the host or mount the file read-write");
        }
        let new_token = generate_token();
        let staged = match self
            .vault
            .rewrap_stage(&principal, &p.name, &new_token)
            .await
        {
            Ok(r) => r,
            Err(e) => return error_json(&format!("{e:#}")),
        };
        if !staged.failed.is_empty() {
            let _ = self.vault.rewrap_abort(&principal, &p.name).await;
            return error_json(&format!(
                "cannot unwrap namespaces {:?} with the current token; nothing changed",
                staged.failed
            ));
        }
        if let Err(e) = self.registry.replace_token(&p.name, &new_token).await {
            let _ = self.vault.rewrap_abort(&principal, &p.name).await;
            return error_json(&e);
        }
        // A user without any vault namespace has nothing staged and nothing to promote;
        // that is a successful rotation, not an error.
        let committed = if staged.namespaces.is_empty() {
            Ok(crate::vault::RewrapReport::default())
        } else {
            self.vault.rewrap_commit(&principal, &p.name).await
        };
        self.vault
            .audit_action(&principal.name, "user-rotate", &p.name);
        match committed {
            Ok(r) if r.failed.is_empty() => json!({"name": p.name, "token": new_token,
                "namespaces_rewrapped": r.namespaces,
                "note": "store this token now; the old one no longer works"})
            .to_string(),
            Ok(r) => json!({"name": p.name, "token": new_token,
                "namespaces_rewrapped": r.namespaces, "pending": r.failed,
                "warning": "some namespace keys are still staged; they stay readable with the new token and are promoted on the next rotate or commit"})
            .to_string(),
            Err(e) => error_json(&format!(
                "token replaced but the commit step failed: {e:#}; the new token is {new_token}"
            )),
        }
    }

    #[tool(
        description = "Remove a user (admin only). The acting admin first takes over every vault namespace the user held, so no secret is orphaned. Refuses to remove yourself or the last admin."
    )]
    pub(crate) async fn admin_user_delete(
        &self,
        Parameters(p): Parameters<UserNameParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = self.require_full(&principal, &parts) {
            return error_json(&e);
        }
        if p.name == principal.name {
            return error_json("refusing to remove the user you are authenticated as");
        }
        let taken = match self.vault.adopt_namespaces(&principal, &p.name).await {
            Ok(t) => t,
            Err(e) => return error_json(&format!("{e:#}")),
        };
        match self.registry.delete_user(&p.name).await {
            Ok(true) => {
                let dropped = self.vault.drop_user_keys(&principal.name, &p.name);
                self.vault.end_elevation(&p.name);
                self.vault
                    .audit_action(&principal.name, "user-delete", &p.name);
                json!({"deleted": true, "name": p.name, "namespaces_taken_over": taken,
                       "keys_dropped": dropped})
                .to_string()
            }
            Ok(false) => json!({"deleted": false, "note": "no such user"}).to_string(),
            Err(e) => error_json(&e),
        }
    }

    #[tool(
        description = "Read the audit log (admin only): vault and knowledge-base actions with user, action and names, never values. Filter by user or action."
    )]
    pub(crate) async fn admin_audit(
        &self,
        Parameters(p): Parameters<AuditParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = may_read(&principal) {
            return error_json(&e);
        }
        let limit = p.limit.unwrap_or(50).clamp(1, 500);
        let rows = self
            .vault
            .audit_query(limit, p.principal.as_deref(), p.action.as_deref());
        json!({"rows": rows.iter().map(|(kind, ts, who, action, ns, target)| json!({
            "kind": kind, "ts": ts, "principal": who, "action": action,
            "namespace": ns, "target": target})).collect::<Vec<_>>()})
        .to_string()
    }

    #[tool(
        description = "The settings that can be changed while the service runs (admin only): each with its value, where the value comes from (file, env or default), its default, and whether a restart is pending. They are stored in the settings file, which overrides the environment."
    )]
    pub(crate) async fn admin_settings(&self, McpExtension(parts): McpExtension<Parts>) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = may_read(&principal) {
            return error_json(&e);
        }
        let view = self.settings.view(&self.cfg);
        json!({
            "file": self.settings.path().display().to_string(),
            "writable": self.settings.writable(),
            "pending_restart": view.iter().filter(|v| v.pending_restart).map(|v| v.name).collect::<Vec<_>>(),
            "settings": view,
        })
        .to_string()
    }

    #[tool(
        description = "Change one setting (admin only). The whole configuration is validated first; an invalid value is refused and nothing is saved. It is written to the settings file and applies at once, except settings marked as needing a restart. A change that would lock the host you are using out of the admin module is refused."
    )]
    pub(crate) async fn admin_setting_set(
        &self,
        Parameters(p): Parameters<SettingSetParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let power = match self.power_of(&principal, &parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if power == Power::Limited && crate::settings::session_only(&p.key) {
            return error_json(&format!("{} decides who gets in, so changing it needs a signed-in administrator session, not an elevation", p.key));
        }
        match self.settings.set(
            &p.key,
            &p.value,
            &lockout_check(Requester::of(&parts, power)),
        ) {
            Ok(c) => {
                self.vault
                    .audit_action(&principal.name, "setting-set", &p.key);
                json!({"ok": true, "key": c.key, "restart_required": c.restart_required})
                    .to_string()
            }
            Err(e) => error_json(&e),
        }
    }

    #[tool(
        description = "Remove a setting from the settings file (admin only): the environment value, or the default, applies again."
    )]
    pub(crate) async fn admin_setting_unset(
        &self,
        Parameters(p): Parameters<SettingKeyParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        let power = match self.power_of(&principal, &parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if power == Power::Limited && crate::settings::session_only(&p.key) {
            return error_json(&format!("{} decides who gets in, so changing it needs a signed-in administrator session, not an elevation", p.key));
        }
        match self
            .settings
            .unset(&p.key, &lockout_check(Requester::of(&parts, power)))
        {
            Ok(c) => {
                self.vault
                    .audit_action(&principal.name, "setting-unset", &p.key);
                json!({"ok": true, "key": c.key, "restart_required": c.restart_required})
                    .to_string()
            }
            Err(e) => error_json(&e),
        }
    }

    #[tool(
        description = "The effective configuration (admin only): every variable the service reads with its current value. Secrets are shown only as set or unset."
    )]
    pub(crate) async fn admin_config(&self, McpExtension(parts): McpExtension<Parts>) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = may_read(&principal) {
            return error_json(&e);
        }
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "registry_writable": self.registry.writable(),
            "runtime": crate::config::runtime_info(),
            "variables": self.cfg.describe().iter().map(|(name, value, secret, set)| json!({
                "name": name, "value": value, "secret": secret, "set": set})).collect::<Vec<_>>(),
        })
        .to_string()
    }

    #[tool(
        description = "Let an operator (or admin) user change things through the admin module for a limited time, 1 to 720 minutes (admin, signed in). An elevation grants operations, not authority: no admin/operator flags, OIDC identities, session-only settings, rotating or deleting users, or granting elevations. It ends by itself and can be ended early with admin_elevate_end."
    )]
    pub(crate) async fn admin_elevate(
        &self,
        Parameters(p): Parameters<ElevateParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = self.require_full(&principal, &parts) {
            return error_json(&e);
        }
        if !(1..=720).contains(&p.minutes) {
            return error_json("minutes must be between 1 and 720");
        }
        let Some(target) = self
            .registry
            .list_users()
            .await
            .into_iter()
            .find(|u| u.name == p.user)
        else {
            return error_json(&format!("no such user {:?}", p.user));
        };
        if !target.admin && !target.operator {
            return error_json("only an operator or admin user can hold an elevation; mark the user as operator first");
        }
        let note: String = p
            .note
            .unwrap_or_default()
            .trim()
            .chars()
            .take(200)
            .collect();
        let until = self
            .vault
            .elevate(&target.name, p.minutes, &principal.name, &note);
        self.vault.audit_action(
            &principal.name,
            "elevate",
            &format!(
                "{} for {} min{}",
                target.name,
                p.minutes,
                if note.is_empty() {
                    String::new()
                } else {
                    format!(": {note}")
                }
            ),
        );
        json!({"ok": true, "user": target.name, "until": until, "until_iso": iso(until)})
            .to_string()
    }

    #[tool(
        description = "End an elevation now. An operator ends its own (leave user out); an admin in a signed-in session can end anyone's."
    )]
    pub(crate) async fn admin_elevate_end(
        &self,
        Parameters(p): Parameters<ElevateEndParams>,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = may_read(&principal) {
            return error_json(&e);
        }
        let who = p.user.unwrap_or_else(|| principal.name.clone());
        if who != principal.name {
            if let Err(e) = self.require_full(&principal, &parts) {
                return error_json(&format!("ending someone else's elevation: {e}"));
            }
        }
        let ended = self.vault.end_elevation(&who);
        if ended {
            self.vault
                .audit_action(&principal.name, "elevate-end", &who);
        }
        json!({"ended": ended, "user": who}).to_string()
    }

    #[tool(
        description = "The elevations in force: who holds one, until when, who granted it and why (admin or operator)."
    )]
    pub(crate) async fn admin_elevations(
        &self,
        McpExtension(parts): McpExtension<Parts>,
    ) -> String {
        let principal = match principal_of(&parts) {
            Ok(p) => p,
            Err(e) => return error_json(&e),
        };
        if let Err(e) = may_read(&principal) {
            return error_json(&e);
        }
        json!({"elevations": self.vault.elevations().into_iter().map(|(user, until, by, note, created)| json!({
            "user": user, "until": until, "until_iso": iso(until), "granted_by": by,
            "note": note, "granted_at": created})).collect::<Vec<_>>()})
        .to_string()
    }
}

fn iso(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.to_rfc3339())
        .unwrap_or_default()
}
