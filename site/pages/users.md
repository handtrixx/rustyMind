---
title: Users and tokens
nav: use
order: 70
description: Create users, assign multiple keys and optional HTTP/MCP roots, set scopes and modules, rotate tokens, or delete users from the GUI, rmctl, MCP or by hand.
---
# Users, keys and HTTP/MCP roots

A **user** is one real-life principal: a person, an agent, a server or a pipeline. Each user has
one or more keys and the limits that apply to that principal. You do not need a separate user
identity for each agent or device. All users live in the **user registry**, a JSON file named by
`USERS_FILE`.

## Registry shape

```json
{"users": [
  {"name": "research-agent", "token": "<legacy or primary token>",
   "keys": ["<additional key>"], "root_url": "/mcp/research",
   "collections": ["acme/kb-main"], "modules": ["kb-read"]},
  {"name": "deploy-app", "token": "<64 hex characters>",
   "collections": ["acme/kb-main"], "write_repos": ["acme/kb-main"],
   "modules": ["kb-read", "kb-write"]}
]}
```

| Field | Meaning |
|---|---|
| `name` | 1-64 characters of letters, digits, `.`, `_` or `-`; appears in logs and the audit log |
| `token` | legacy or primary bearer token; generated tokens are 64 hex characters. It may be empty for a key-only entry |
| `keys` | additional bearer keys belonging to the same user; every key resolves to this principal |
| `root_url` | optional unique HTTP/MCP root below the configured `MCP_PATH`, such as `/mcp/research`; empty keeps legacy routing |
| `admin` | full read scope and access to the admin-only [modules](modules.html) |
| `operator` | may read the admin module and, while an [elevation](admin.html) is in force, change users and everyday settings; not an admin |
| `collections` | the knowledge-base repositories the user may read; empty means all |
| `write_repos` | the repositories the user may write through the write tools; empty means none |
| `modules` | modules the user may use; empty means every enabled module |
| `bundles` | file bundles the user may sync; empty means every configured bundle |
| `oidc` | identities allowed to sign in as this user (`sub:<subject>` or `email:<address>`) |
| `host` | optional host binding used for host-note defaults |

All keys for a user have the same scopes and modules. Duplicate names and keys are rejected, and
roots must be canonical absolute paths without traversal, repeated separators or a trailing slash.
Duplicate, ancestor/descendant, and module-route-overlapping roots are refused so one user's root
can never capture another user's routes. Validation runs both when the registry is loaded and
before writes are persisted. A root-bound user can use only its assigned root and subpaths; it
cannot use legacy `/mcp`. Legacy users without a root retain the existing routes. Root route
changes require a restart. Creating or updating a user together with additional keys is one
atomic registry write; a failure keeps neither the user change nor the new keys.

The file is a secret: it holds every key. Keep it mode 600, back it up only to encrypted storage,
and never commit it. The service reloads the file when it changes and fails closed on invalid
content. A legacy `vault` entry in `modules` is disabled and never grants other modules.

## Scopes and tenancy

For two people with separate repositories, each person can have several keys without creating
separate person/agent identities:

```json
{"users": [
  {"name": "alice", "token": "<legacy token>", "keys": ["<laptop key>", "<agent key>"],
   "root_url": "/mcp/alice", "collections": ["acme/kb-alice"],
   "write_repos": ["acme/kb-alice"], "modules": ["kb-read", "kb-write"],
   "oidc": ["sub:<alice's subject>"]},
  {"name": "bob", "token": "<64 hex>", "root_url": "/mcp/bob",
   "collections": ["acme/kb-bob"], "write_repos": ["acme/kb-bob"],
   "modules": ["kb-read", "kb-write"], "oidc": ["sub:<bob's subject>"]}
]}
```

- **Reading** is limited to `collections`.
- **Writing** is limited to `write_repos`; every commit carries `Written-by: <user>`.
- **No administration**: neither person nor agent can use the admin module or the mirror unless
  you make them an admin or an [operator](admin.html).
- Authorization is per user, not per key: all keys for a user share `collections`, `write_repos`
  and `modules`. Use a separate user only for a genuinely different principal and scope.

## Create, update and list users

```bash
rmctl users set alice --root-url /mcp/alice --add-keys 2
rmctl users set deploy-app --modules kb-read,kb-write --write-repos acme/kb-main
rmctl users rotate alice             # rotate the legacy token
rmctl users delete alice
rmctl users                           # names, scopes and key fingerprints
```

Option flags: `--admin` or `--no-admin`, `--collections`, `--write-repos`, `--modules`,
`--bundles`, `--oidc` (comma-separated lists), `--root-url`, and `--add-keys N`.
A new user's legacy token and any keys requested with `--add-keys` are printed **once**, on
standard output only, so capture them with `$(...)` and store them in your CI credential manager
or another approved secret location.

`users` shows a short **fingerprint of every accepted key**, never a key value. The legacy
`token_fp` remains stable when additional keys are added; `key_fps` contains all accepted keys.
Use fingerprints to identify consumers without exposing credentials.

## Rotate a legacy token

Rotation replaces the legacy `token` in `users.json` and verifies that the new token authenticates
while the old legacy token is rejected. **Additional entries in `keys` are not revoked by this
operation.** If a key must be retired, use a separate approved registry administration procedure;
do not assume that rotating the legacy token revokes every key. The registry reloads on modification
time; allow a short window for the reload. The host-side helper performs the same operation with a
backup and rollback:

```bash
python3 tools/ops/rotate-token.py research-agent --users-file ./users.json \
  --url http://127.0.0.1:8000 --admin admin
```

Give new credentials to the consumer through your approved secret-distribution process. Do not
print them in logs or paste them into a document.

## Delete a user

Deleting a user removes the registry entry, ends any elevation and makes all of that user's keys
stop working. The registry refuses a change that would leave it with no admin, for example deleting
or demoting the last one. The user's previous audit rows remain for history.
