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
- `admin` grants full read scope, vault grants and the detailed status view.

The registry is reloaded when the file changes, and fails closed: if it cannot be read, nobody
is authorised.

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

## Two ways in

Clients talk to the service over HTTP:

- **MCP**, for agents: a streamable-HTTP MCP endpoint (`MCP_PATH`, default `/mcp`) exposing
  the [tools](reference-tools.html).
- **REST**, for deployments: `/v1/vault/...` endpoints, used by the `rmvault` client to fetch
  secrets while a service starts.

`rmctl` and `rmvault` are the command-line clients for the two.

## What is not in the box

rustyMind does not run your embeddings model, does not host your git server, and does not
replace a password manager for people. A Vaultwarden mirror is available as an optional
one-way copy of the vault for that purpose.
