---
title: Modules
nav: use
order: 20
description: Switch rustyMind features on and off per instance, per endpoint and per user with modules.
---
# Modules

rustyMind is one service, but you rarely want every client to see every feature. A **module**
is a named group of MCP tools. You choose which modules exist, where they are served and who
may use them, at three independent levels. A tool is available to a request only when all
three levels allow it.

| Module | What it covers | Admin only |
|---|---|---|
| `kb-read` | search, list, read, browse and grep the knowledge base; status; cleanup report | no |
| `kb-write` | create, update, archive and scan pages through the audited write point | no |
| `vault` | store, read, version, restore and share secrets | no |
| `dist` | serve git-backed file bundles (skills, rules, configuration templates) to the hosts that sync them | no |
| `agent-config` | the agent rules (rendered per host), host notes and skills from one git repository, over MCP only; served where `AGENT_CONFIG_REPO` is set (see [Rules, host notes and skills](skills.html)) | no |
| `agent-config-write` | change the agent rules, host notes and skills through the audited write point: shared rules and shared skills by admins, a host's own note by its token, private skills by their author (see [Rules, host notes and skills](skills.html)) | no |
| `mirror` | the optional one-way mirrors (vault to Vaultwarden, repositories to a git remote) | yes |
| `admin` | users and tokens, audit log, effective configuration, key re-wrap | yes |

The [tool reference](reference-tools.html) lists the exact tools of each module with their
parameters. It is generated from the code, so it is always current.

## Level 1: the instance

Set `MODULES` to a comma-separated list. An empty value enables all eight.

```bash
# a read-only knowledge-base server: no writes, no vault, no admin
MODULES=kb-read
```

A module that is not listed is gone on every transport: it does not appear in `tools/list`,
the REST door answers 403, and the web GUI hides its pages. A typo in the list stops the
service at start with a message that names the known modules, so a misspelling cannot
silently disable a module.

## Level 2: the endpoint

Every enabled module also has its own MCP endpoint, next to the combined one:

| URL | Serves |
|---|---|
| `/mcp` | every enabled module the caller may use |
| `/mcp/kb-read`, `/mcp/kb-write`, `/mcp/vault`, `/mcp/dist`, `/mcp/agent-config`, `/mcp/agent-config-write`, `/mcp/mirror`, `/mcp/admin` | only that module |

The path of `/mcp` is `MCP_PATH`. A client that only needs to search the knowledge base can be
pointed at `/mcp/kb-read`: the model never sees a vault tool, and the server would refuse the
call even if it guessed the name. Using a narrow endpoint is a good default for agents.

## Level 3: the user

A user entry in the [user registry](users.html) may carry a `modules` list. An empty or
missing list means every module the instance serves; a list narrows the user to those.

```json
{"name": "research-agent", "token": "<token>", "modules": ["kb-read"]}
```

Two modules are **admin only**: even if listed, they work only for a user with `"admin": true`. The
`admin` module is also open to an **operator** (`"operator": true`), who reads it freely and changes
things only within the limits of an elevation, see [Administering rustyMind](admin.html); the mirrors
stay admin only.

## Where a module is reachable

The three levels decide *what*, the host lists decide *where*:

- `vault` and `mirror` follow `VAULT_HOSTS`.
- `admin` follows `ADMIN_HOSTS`, and `VAULT_HOSTS` when `ADMIN_HOSTS` is empty.
- An empty list means every host in `ALLOWED_HOSTS`.
- `VAULT_ALLOWED_CIDRS` and `ADMIN_ALLOWED_CIDRS` add a rule on the client address, and
  `ADMIN_REQUIRE_SESSION` makes the admin module accept only a signed-in session. See
  [Who may administer, and from where](security.html#who-may-administer-and-from-where).

Publish a second host name that only your private network can reach, list it in both
variables, and the vault and the user management are off the public route. See
[Operations](operations.html).

## Check what you can use

Ask the server, with the token you will use:

```bash
curl -s -H "Authorization: Bearer <token>" https://kb.example.com/v1/modules
rmctl modules          # the same, from a shell
rmctl tools --module kb-read
```

For each module the answer says whether it is `enabled` on the instance and `usable` by you.
The [web GUI](gui.html) shows the same in its sidebar.

## Typical setups

| Consumer | Endpoint | User |
|---|---|---|
| Agent that only reads knowledge | `/mcp/kb-read` | `modules: ["kb-read"]`, `collections` set |
| Agent that also records what it learned | `/mcp` | `modules: ["kb-read", "kb-write"]`, `write_repos` set |
| Server that fetches its secrets at start | REST or `rmvault` | `modules: ["vault"]` |
| Agent that reads its rules and skills | MCP (`rules_get`, `skill`) or `rmctl rules` | `modules: ["agent-config"]`, user bound to a host (see [Rules, host notes and skills](skills.html)) |
| Host that keeps skills and rules in step | REST or `rmctl sync` | `modules: ["dist"]`, `bundles` set (see [Sync files to hosts](dist.html)) |
| You, managing everything | `/mcp` and the web GUI | `admin: true` |

Next: [connect a client](clients.html), [use it from CI](ci.html), [manage users](users.html).
