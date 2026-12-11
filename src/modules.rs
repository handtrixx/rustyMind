//! Modules: groups of tools that are enabled per instance, per endpoint and per user.
//!
//! Every tool belongs to exactly one module. The table below is the single source of
//! truth: the server filters `tools/list` and enforces calls with it, the REST door
//! (`/v1/tools`) and the web GUI read it, and the documentation generator parses it
//! (keep the `("tool", Module::X)` tuple form so `tools/build_site.py` can read it).
//!
//! A tool is usable when ALL of these hold:
//!   1. its module is enabled on the instance (`MODULES`),
//!   2. the endpoint serves it (`/mcp` serves every enabled module, `/mcp/<module>` one),
//!   3. the user may use the module (`modules` in the registry; empty = all),
//!   4. the user is an admin when the module requires it,
//!   5. the request arrived on a host that may reach the module (`VAULT_HOSTS` for the
//!      vault and mirrors, `ADMIN_HOSTS` for admin),
//!   6. the client address is inside the module's ranges, when it has any
//!      (`VAULT_ALLOWED_CIDRS`, `ADMIN_ALLOWED_CIDRS`),
//!   7. for the admin module's changing tools, the caller signed in with a session, or holds a
//!      time-boxed elevation, when `ADMIN_REQUIRE_SESSION`; reading stays open to tokens.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Module {
    KbRead,
    KbWrite,
    Vault,
    Dist,
    AgentConfig,
    AgentConfigWrite,
    Mirror,
    Admin,
}

/// (module, name, one-line description, admin-only)
pub const MODULES: &[(Module, &str, &str, bool)] = &[
    (
        Module::KbRead,
        "kb-read",
        "Search, list, read and grep the knowledge base, within the user's read scope.",
        false,
    ),
    (
        Module::KbWrite,
        "kb-write",
        "Create, update and archive knowledge-base pages through the audited write point.",
        false,
    ),
    (
        Module::Vault,
        "vault",
        "Store, read, version, restore and share secrets in encrypted namespaces.",
        false,
    ),
    (
        Module::Dist,
        "dist",
        "Serve git-backed file bundles (skills, rules, configuration templates) with hashes and file modes to the hosts that sync them.",
        false,
    ),
    (
        Module::AgentConfig,
        "agent-config",
        "Serve the agent rules (rendered per host), host notes and skills from one configuration repository, over MCP only.",
        false,
    ),
    (
        Module::AgentConfigWrite,
        "agent-config-write",
        "Change the agent rules, host notes and skills through the audited write point: shared rules and shared skills by admins, a host's own note by its token, private skills by their author.",
        false,
    ),
    (
        Module::Mirror,
        "mirror",
        "Run the optional one-way mirrors (vault to Vaultwarden, knowledge-base repos to a remote).",
        true,
    ),
    (
        Module::Admin,
        "admin",
        "Manage users and tokens, read the audit log and the effective configuration.",
        true,
    ),
];

/// Every tool and the module it belongs to.
pub const TOOL_MODULES: &[(&str, Module)] = &[
    ("semantic_search", Module::KbRead),
    ("list_memories", Module::KbRead),
    ("kb_read_page", Module::KbRead),
    ("kb_browse", Module::KbRead),
    ("kb_grep", Module::KbRead),
    ("semantic_status", Module::KbRead),
    ("kb_cleanup_report", Module::KbRead),
    ("kb_new", Module::KbWrite),
    ("kb_update", Module::KbWrite),
    ("kb_archive", Module::KbWrite),
    ("kb_scan", Module::KbWrite),
    ("vault_put", Module::Vault),
    ("vault_get", Module::Vault),
    ("vault_list", Module::Vault),
    ("vault_delete", Module::Vault),
    ("vault_history", Module::Vault),
    ("vault_restore", Module::Vault),
    ("vault_grant", Module::Vault),
    ("vault_revoke", Module::Vault),
    ("dist_list", Module::Dist),
    ("dist_manifest", Module::Dist),
    ("dist_get", Module::Dist),
    ("rules_get", Module::AgentConfig),
    ("host_note_get", Module::AgentConfig),
    ("skill", Module::AgentConfig),
    ("skill_file", Module::AgentConfig),
    ("rules_set", Module::AgentConfigWrite),
    ("host_note_set", Module::AgentConfigWrite),
    ("skill_put", Module::AgentConfigWrite),
    ("skill_file_put", Module::AgentConfigWrite),
    ("skill_archive", Module::AgentConfigWrite),
    ("vault_mirror", Module::Mirror),
    ("kb_mirror", Module::Mirror),
    ("admin_users", Module::Admin),
    ("admin_user_set", Module::Admin),
    ("admin_user_rotate", Module::Admin),
    ("admin_user_delete", Module::Admin),
    ("admin_audit", Module::Admin),
    ("admin_config", Module::Admin),
    ("admin_settings", Module::Admin),
    ("admin_setting_set", Module::Admin),
    ("admin_setting_unset", Module::Admin),
    ("admin_elevate", Module::Admin),
    ("admin_elevate_end", Module::Admin),
    ("admin_elevations", Module::Admin),
    ("vault_rewrap", Module::Admin),
];

impl Module {
    pub fn all() -> Vec<Module> {
        MODULES.iter().map(|m| m.0).collect()
    }

    pub fn name(self) -> &'static str {
        MODULES
            .iter()
            .find(|m| m.0 == self)
            .map(|m| m.1)
            .unwrap_or("?")
    }

    pub fn requires_admin(self) -> bool {
        MODULES.iter().find(|m| m.0 == self).is_some_and(|m| m.3)
    }

    pub fn parse(name: &str) -> Option<Module> {
        let n = name.trim().to_lowercase().replace('_', "-");
        MODULES.iter().find(|m| m.1 == n).map(|m| m.0)
    }

    /// Tools of this module, in table order.
    pub fn tools(self) -> Vec<&'static str> {
        TOOL_MODULES
            .iter()
            .filter(|t| t.1 == self)
            .map(|t| t.0)
            .collect()
    }
}

pub fn module_of(tool: &str) -> Option<Module> {
    TOOL_MODULES.iter().find(|t| t.0 == tool).map(|t| t.1)
}

/// Parse and validate a list of module names. Unknown names are an error, so a typo in
/// `MODULES` or in the registry fails loudly instead of silently disabling a module.
pub fn parse_list(names: &[String]) -> Result<Vec<Module>, String> {
    let mut out = Vec::new();
    for n in names {
        let m = Module::parse(n).ok_or_else(|| {
            format!(
                "unknown module {n:?} (known: {})",
                MODULES.iter().map(|m| m.1).collect::<Vec<_>>().join(", ")
            )
        })?;
        if !out.contains(&m) {
            out.push(m);
        }
    }
    Ok(out)
}

/// What the gate knows about a request beyond who and where it is addressed: how the caller
/// authenticated and from which client address (see `cidr::client_address`).
#[derive(Debug, Clone, Default)]
pub struct AccessCtx {
    /// Authenticated with a sign-in session (cookie), not a token.
    pub via_session: bool,
    pub client_ip: Option<std::net::IpAddr>,
    /// The socket peer and the raw `X-Forwarded-For` value, kept so a settings change can work
    /// out the client address again under the trusted proxies it would introduce.
    pub peer: Option<std::net::IpAddr>,
    pub forwarded_for: Option<String>,
    /// The token's user has an active elevation (see `admin_elevate`).
    pub elevated: bool,
}

/// Admin tools a token may call without a session or an elevation, even when
/// `ADMIN_REQUIRE_SESSION` is on: they only read, or end the caller's own elevation.
pub const ADMIN_TOKEN_TOOLS: &[&str] = &[
    "admin_users",
    "admin_audit",
    "admin_config",
    "admin_settings",
    "admin_elevations",
    "admin_elevate_end",
];

/// The gate behind `tools/list`, MCP calls and the REST door, as a pure function.
///
/// `host` is the request's `Host` header. Rules, in order: the tool exists; its module is
/// enabled on the instance; the endpoint serves it; the user may use the module (and is
/// an admin where the module requires it); the host may reach the module.
#[cfg(test)]
pub fn check_tool(
    cfg: &crate::config::Config,
    scope: Option<Module>,
    principal: Option<&crate::identity::Principal>,
    host: Option<&str>,
    tool: &str,
) -> Result<(), String> {
    check_tool_ctx(cfg, scope, principal, host, tool, &AccessCtx::default())
}

/// [`check_tool`] with the request's access context: after the host rule, the client address
/// must be inside the module's address ranges (when it has any), and the admin module can be
/// restricted to signed-in sessions.
pub fn check_tool_ctx(
    cfg: &crate::config::Config,
    scope: Option<Module>,
    principal: Option<&crate::identity::Principal>,
    host: Option<&str>,
    tool: &str,
    ctx: &AccessCtx,
) -> Result<(), String> {
    let module = module_of(tool).ok_or_else(|| format!("unknown tool {tool:?}"))?;
    if !cfg.module_enabled(module) {
        return Err(format!(
            "module {} is not enabled on this server",
            module.name()
        ));
    }
    if scope.is_some_and(|s| s != module) {
        return Err(format!(
            "tool {tool} is not served on this endpoint (module {})",
            module.name()
        ));
    }
    let principal =
        principal.ok_or_else(|| "unauthenticated: no principal for this request".to_string())?;
    if !principal.may_use(module) {
        return Err(format!("you may not use the {} module", module.name()));
    }
    let hosts = cfg.hosts_for(module);
    if !hosts.is_empty() && !host.is_some_and(|h| crate::config::host_matches(h, &hosts)) {
        return Err(format!(
            "the {} module is not served on this host",
            module.name()
        ));
    }
    let cidrs = cfg.cidrs_for(module);
    if !cidrs.is_empty()
        && !ctx
            .client_ip
            .is_some_and(|ip| crate::cidr::any_contains(&cidrs, ip))
    {
        return Err(format!(
            "the {} module is not served to this address",
            module.name()
        ));
    }
    if module == Module::Admin
        && cfg.live_settings().admin_require_session
        && !ctx.via_session
        && !ctx.elevated
        && !ADMIN_TOKEN_TOOLS.contains(&tool)
    {
        return Err(
            "changing things in the admin module needs a signed-in session or an active elevation on this server; a token may only read"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::identity::Principal;

    fn cfg_all() -> Config {
        Config {
            modules: Module::all(),
            ..Default::default()
        }
    }

    fn user(admin: bool, mods: &[Module]) -> Principal {
        Principal {
            name: "u".into(),
            admin,
            collections: vec![],
            write_repos: vec![],
            modules: mods.to_vec(),
            bundles: vec![],
            operator: false,
            host: String::new(),
        }
    }

    #[test]
    fn gate_rules_in_order() {
        let cfg = cfg_all();
        let u = user(false, &[]);
        let a = user(true, &[]);
        // open user: kb and vault yes, admin-only modules no
        assert!(check_tool(&cfg, None, Some(&u), None, "semantic_search").is_ok());
        assert!(check_tool(&cfg, None, Some(&u), None, "vault_get").is_ok());
        assert!(check_tool(&cfg, None, Some(&u), None, "admin_users")
            .unwrap_err()
            .contains("may not use"));
        assert!(check_tool(&cfg, None, Some(&u), None, "kb_mirror").is_err());
        assert!(check_tool(&cfg, None, Some(&a), None, "admin_users").is_ok());
        // unknown tool, no principal
        assert!(check_tool(&cfg, None, Some(&a), None, "nope")
            .unwrap_err()
            .contains("unknown tool"));
        assert!(check_tool(&cfg, None, None, None, "semantic_search")
            .unwrap_err()
            .contains("unauthenticated"));
    }

    #[test]
    fn instance_endpoint_and_user_restrictions() {
        // module disabled on the instance
        let off = Config {
            modules: vec![Module::KbRead],
            ..Default::default()
        };
        let a = user(true, &[]);
        assert!(check_tool(&off, None, Some(&a), None, "semantic_search").is_ok());
        assert!(check_tool(&off, None, Some(&a), None, "vault_get")
            .unwrap_err()
            .contains("not enabled"));
        // scoped endpoint serves one module only
        let cfg = cfg_all();
        assert!(check_tool(
            &cfg,
            Some(Module::KbRead),
            Some(&a),
            None,
            "semantic_search"
        )
        .is_ok());
        assert!(
            check_tool(&cfg, Some(Module::KbRead), Some(&a), None, "vault_get")
                .unwrap_err()
                .contains("not served on this endpoint")
        );
        // a user limited to kb-read cannot call kb-write or vault tools, even as admin
        let ro = user(true, &[Module::KbRead]);
        assert!(check_tool(&cfg, None, Some(&ro), None, "kb_grep").is_ok());
        assert!(check_tool(&cfg, None, Some(&ro), None, "kb_new").is_err());
        assert!(check_tool(&cfg, None, Some(&ro), None, "admin_users").is_err());
    }

    #[test]
    fn address_ranges_and_session_requirement_apply_to_their_modules() {
        let cidrs = |v: &[&str]| {
            crate::cidr::parse_list(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
        };
        let cfg = Config {
            modules: Module::all(),
            ..Config::with_live(|l| {
                l.admin_cidrs = cidrs(&["203.0.113.0/24"]);
                l.vault_cidrs = cidrs(&["198.51.100.0/24"]);
            })
        };
        let a = user(true, &[]);
        let at = |ip: &str, session: bool| AccessCtx {
            via_session: session,
            client_ip: Some(ip.parse().unwrap()),
            ..Default::default()
        };
        // admin: only from its own range; the vault's range does not open it
        assert!(check_tool_ctx(
            &cfg,
            None,
            Some(&a),
            None,
            "admin_users",
            &at("203.0.113.9", false)
        )
        .is_ok());
        assert!(check_tool_ctx(
            &cfg,
            None,
            Some(&a),
            None,
            "admin_users",
            &at("198.51.100.9", false)
        )
        .unwrap_err()
        .contains("not served to this address"));
        assert!(
            check_tool_ctx(
                &cfg,
                None,
                Some(&a),
                None,
                "admin_users",
                &AccessCtx::default()
            )
            .is_err(),
            "no address, no access"
        );
        // vault: its own range, and the mirrors share it
        assert!(check_tool_ctx(
            &cfg,
            None,
            Some(&a),
            None,
            "vault_get",
            &at("198.51.100.9", false)
        )
        .is_ok());
        assert!(check_tool_ctx(
            &cfg,
            None,
            Some(&a),
            None,
            "vault_get",
            &at("203.0.113.9", false)
        )
        .is_err());
        assert!(check_tool_ctx(
            &cfg,
            None,
            Some(&a),
            None,
            "kb_mirror",
            &at("203.0.113.9", false)
        )
        .is_err());
        // the knowledge base has no address rule
        assert!(check_tool_ctx(
            &cfg,
            None,
            Some(&a),
            None,
            "semantic_search",
            &at("192.0.2.1", false)
        )
        .is_ok());
        // admin needs a session when the setting says so; other modules are unaffected
        let strict = Config {
            modules: Module::all(),
            ..Config::with_live(|l| l.admin_require_session = true)
        };
        assert!(check_tool_ctx(
            &strict,
            None,
            Some(&a),
            None,
            "admin_user_set",
            &at("203.0.113.9", false)
        )
        .unwrap_err()
        .contains("signed-in session"));
        assert!(check_tool_ctx(
            &strict,
            None,
            Some(&a),
            None,
            "admin_user_set",
            &at("203.0.113.9", true)
        )
        .is_ok());
        assert!(check_tool_ctx(
            &strict,
            None,
            Some(&a),
            None,
            "vault_get",
            &at("203.0.113.9", false)
        )
        .is_ok());
    }

    #[test]
    fn tokens_read_but_change_only_with_a_session_or_an_elevation() {
        let strict = Config {
            modules: Module::all(),
            ..Config::with_live(|l| l.admin_require_session = true)
        };
        let mut op = user(false, &[]);
        op.operator = true;
        let admin = user(true, &[]);
        let ctx = |session: bool, elevated: bool| AccessCtx {
            via_session: session,
            elevated,
            ..Default::default()
        };
        let ok = |p: &Principal, tool: &str, c: &AccessCtx| {
            check_tool_ctx(&strict, None, Some(p), None, tool, c).is_ok()
        };
        for tool in ADMIN_TOKEN_TOOLS {
            assert!(ok(&op, tool, &ctx(false, false)), "{tool} read by token");
            assert!(
                ok(&admin, tool, &ctx(false, false)),
                "{tool} read by admin token"
            );
        }
        let changing = [
            "admin_user_set",
            "admin_user_rotate",
            "admin_user_delete",
            "admin_setting_set",
            "admin_setting_unset",
            "admin_elevate",
            "vault_rewrap",
        ];
        for tool in changing {
            assert!(!ok(&op, tool, &ctx(false, false)), "{tool}: token refused");
            assert!(
                !ok(&admin, tool, &ctx(false, false)),
                "{tool}: admin token refused"
            );
            assert!(
                ok(&op, tool, &ctx(false, true)),
                "{tool}: elevated passes the gate"
            );
            assert!(
                ok(&admin, tool, &ctx(true, false)),
                "{tool}: session passes"
            );
        }
        // an operator is not an admin: the mirrors stay closed to it
        assert!(!ok(&op, "kb_mirror", &ctx(false, true)));
        // no flag, no admin module
        let plain = user(false, &[]);
        assert!(!ok(&plain, "admin_users", &ctx(true, true)));
    }

    #[test]
    fn host_gates_apply_per_module() {
        let cfg = Config {
            modules: Module::all(),
            ..Config::with_live(|l| l.vault_hosts = vec!["vault.internal.example.com".into()])
        };
        let a = user(true, &[]);
        let pub_host = Some("kb.example.com");
        let int_host = Some("vault.internal.example.com");
        assert!(
            check_tool(&cfg, None, Some(&a), pub_host, "semantic_search").is_ok(),
            "kb stays public"
        );
        assert!(check_tool(&cfg, None, Some(&a), pub_host, "vault_get")
            .unwrap_err()
            .contains("not served on this host"));
        assert!(check_tool(&cfg, None, Some(&a), int_host, "vault_get").is_ok());
        // admin falls back to the vault hosts until ADMIN_HOSTS says otherwise
        assert!(check_tool(&cfg, None, Some(&a), pub_host, "admin_users").is_err());
        assert!(check_tool(&cfg, None, Some(&a), int_host, "admin_users").is_ok());
        let cfg2 = Config {
            modules: Module::all(),
            ..Config::with_live(|l| {
                l.vault_hosts = vec!["vault.internal.example.com".into()];
                l.admin_hosts = vec!["admin.example.com".into()];
            })
        };
        assert!(check_tool(&cfg2, None, Some(&a), int_host, "admin_users").is_err());
        assert!(check_tool(
            &cfg2,
            None,
            Some(&a),
            Some("admin.example.com:8443"),
            "admin_users"
        )
        .is_ok());
        // no Host header at all fails closed where a gate exists
        assert!(check_tool(&cfg2, None, Some(&a), None, "vault_get").is_err());
    }

    #[test]
    fn every_tool_has_exactly_one_module() {
        let mut seen = std::collections::HashSet::new();
        for (t, _) in TOOL_MODULES {
            assert!(seen.insert(*t), "tool {t} listed twice");
        }
        for m in Module::all() {
            assert!(!m.tools().is_empty(), "module {} has no tools", m.name());
        }
    }

    #[test]
    fn names_roundtrip_and_typos_fail() {
        for m in Module::all() {
            assert_eq!(Module::parse(m.name()), Some(m));
        }
        assert_eq!(Module::parse("KB_READ"), Some(Module::KbRead));
        assert!(parse_list(&["vault".into(), "valt".into()]).is_err());
        assert_eq!(
            parse_list(&["vault".into(), "vault".into()]).unwrap(),
            vec![Module::Vault]
        );
    }

    #[test]
    fn admin_modules_require_admin() {
        assert!(Module::Admin.requires_admin());
        assert!(Module::Mirror.requires_admin());
        assert!(!Module::KbRead.requires_admin());
        assert!(!Module::Vault.requires_admin());
    }
}
