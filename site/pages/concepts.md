---
title: Concepts
nav: start
order: 20
description: The few ideas behind rustyMind - users, scopes, the knowledge base, namespaces and the vault.
---
# Concepts

rustyMind is one process with two stores behind one authentication layer.

## Users and tokens

Everything starts from the **user registry**, a JSON file (`USERS_FILE`). Each entry is one
client: a person, an agent, a server.

```json
{"users": [
  {"name": "admin", "token": "<64 hex characters>", "admin": true},
  {"name": "agent-a", "token": "<64 hex characters>",
   "collections": ["acme/kb-main"], "write_repos": []},
  {"name": "ci", "token": "<64 hex characters>", "collections": ["acme/kb-main"],
   "write_repos": ["acme/kb-main"]}
]}
```

- `name` identifies the client in the request log and the audit tables.
- `token` is the bearer token the client sends. Give every client its own; never share one.
- `collections` is the **read scope**: which knowledge-base repositories the client can
  search, list and read. Empty means all configured repositories. The filter is applied by the
  server on every call; a client cannot widen it.
- `write_repos` is the **write scope** for the knowledge-base write tools. Empty means none.
- `modules` limits the user to some of the [modules](modules.html). Empty means all enabled ones.
- `admin` grants full read scope, vault grants, the detailed status view, and the admin-only
  modules.

The registry is reloaded when the file changes, and fails closed: if it cannot be read, nobody
is authorised. Admins can manage it from the service itself; see [Users and tokens](users.html).

## Modules

The tools are grouped into six **modules**: `kb-read`, `kb-write`, `vault`, `dist`, `mirror` and
`admin`. A module can be switched off for the whole instance, served on its own endpoint, and
restricted per user, so an agent gets exactly the features it needs. See [Modules](modules.html).

## The knowledge base

The knowledge base is one or more git repositories (`GIT_REPOS`) of Markdown pages under a
prefix (`GIT_PREFIX`, default `kb`). rustyMind polls them, splits each page at its headings,
embeds the chunks and stores them in Redis. A page whose content did not change is never
embedded again.

Search combines two rankings, vector similarity and BM25 keyword match, and returns the best
chunk of each page. Pages marked as archived or superseded are hidden unless asked for.
See [Knowledge base](knowledge-base.html).

## The vault

The vault stores **entries**, each identified by a **namespace** and a **key**
(`app` / `DB_PASSWORD`). Every namespace has its own random data key. Values are encrypted
with that key; the data key is stored wrapped for each user who may use the namespace.

- A user always has a namespace named like themselves.
- An admin can **grant** a user access to another namespace and **revoke** it again.
- Every change keeps the previous version. See [Vault](vault.html).

## Four ways in

All of them reach the same code on the server, with the same token and the same limits, so a
feature is never available in only one of them:

- **MCP**, for agents: a streamable-HTTP MCP endpoint (`MCP_PATH`, default `/mcp`, plus one
  endpoint per module) exposing the [tools](reference-tools.html). See
  [Connect a client](clients.html).
- **REST**, for scripts and deployments: `POST /v1/tools/<name>` runs any tool, and
  `/v1/vault/...` is the vault API used by `rmvault`. See [Use it from CI](ci.html).
- **Command line**: `rmctl` for every tool, `rmvault` for secrets delivery. See the
  [CLI reference](reference-cli.html).
- **Web GUI**: `/ui`, for people. See [Web GUI](gui.html).

## What is not in the box

rustyMind does not run your embeddings model, does not host your git server, and does not
replace a password manager for people. A Vaultwarden mirror is available as an optional
one-way copy of the vault for that purpose.
