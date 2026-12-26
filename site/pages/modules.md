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

| Module | Purpose | Admin only |
|---|---|---|
| `kb-read` | search, list, read, browse and grep the knowledge base; status; cleanup report | no |
| `kb-write` | create, update, archive and scan pages through the audited write point | no |
| `dist` | serve git-backed file bundles (skills, rules, configuration templates) to hosts that sync them | no |
| `agent-config` | serve rules, host notes and skills from one git repository over MCP | no |
| `agent-config-write` | change rules, host notes and skills through the audited write point | no |
| `mirror` | run the optional one-way knowledge-base git mirror to a dedicated remote | yes |
| `admin` | users and tokens, audit log, effective configuration and elevations | yes |

The [tool reference](reference-tools.html) lists the exact tools of each module with their
parameters. The removed `vault` name is accepted only as a disabled legacy registry value; it
is never enabled or served.

## Level 1: the instance

Set `MODULES` to a comma-separated list. An empty value enables all seven modules.

```bash
# a read-only knowledge-base server: no writes, no admin
MODULES=kb-read
```

## Level 2: the endpoint

| URL | Serves |
|---|---|
| `/mcp` | every enabled module the caller may use |
| `/mcp/kb-read`, `/mcp/kb-write`, `/mcp/dist`, `/mcp/agent-config`, `/mcp/agent-config-write`, `/mcp/mirror`, `/mcp/admin` | only that module |

The path of `/mcp` is `MCP_PATH`. A client that only needs to search the knowledge base can be
pointed at `/mcp/kb-read`: the model never sees other tools, and the server refuses calls outside
that endpoint. Using a narrow endpoint is a good default for agents.

## Level 3: the user

The three levels decide *what*, the host lists decide *where*:

- `mirror` follows `MIRROR_HOSTS` (`VAULT_HOSTS` is a legacy alias).
- `admin` follows `ADMIN_HOSTS`, and `MIRROR_HOSTS` when `ADMIN_HOSTS` is empty.
- An empty list means every host in `ALLOWED_HOSTS`.
- `MIRROR_ALLOWED_CIDRS` (`VAULT_ALLOWED_CIDRS` legacy alias) and `ADMIN_ALLOWED_CIDRS` add a
  rule on the client address, and `ADMIN_REQUIRE_SESSION` makes the admin module accept only a
  signed-in session. See [Who may administer, and from where](security.html#who-may-administer-and-from-where).

Publish a second host name that only your private network can reach, list it in the relevant
variables, and keep mirror or user management off the public route. See [Operations](operations.html).

## Check what you can use

| Consumer | Endpoint | Registry example |
|---|---|---|
| Agent that only reads knowledge | `/mcp/kb-read` | `modules: ["kb-read"]`, `collections` set |
| Agent that also records what it learned | `/mcp` | `modules: ["kb-read", "kb-write"]`, `write_repos` set |
| Agent that reads its rules and skills | MCP (`rules_get`, `skill`) or `rmctl rules` | `modules: ["agent-config"]`, user bound to a host |
| Host that keeps skills and rules in step | REST or `rmctl sync` | `modules: ["dist"]`, `bundles` set |
| You, managing everything | `/mcp` and the web GUI | `admin: true` |
