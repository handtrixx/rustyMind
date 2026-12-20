---
title: Concepts
nav: start
order: 20
description: The few ideas behind rustyMind - users, scopes, modules, the knowledge base and audit history.
---
# Concepts

rustyMind is one process with a git-backed knowledge base, a Redis index and an audit database
behind one authentication layer.

## Users and tokens

A **user** is one client of rustyMind: a person, an agent, a server or a pipeline. Each has a
name, a bearer token and limits stored in the user registry (`USERS_FILE`):

- `collections` is the **read scope** for the knowledge base. Empty means every configured repo.
- `write_repos` is the **write scope** for the knowledge-base write tools. Empty means none.
- `modules` limits the user to some of the [modules](modules.html). Empty means all enabled ones.
- `admin` grants full read scope, the detailed status view and the admin-only modules.
- `operator` may use operational admin tools, but only while an [elevation](admin.html) is active
  when `ADMIN_REQUIRE_SESSION` is enabled.

The registry is a secret file. The service reloads it when its modification time changes and
fails closed on unreadable or invalid content.

## Modules

Tools are grouped into seven **modules**: `kb-read`, `kb-write`, `dist`, `agent-config`,
`agent-config-write`, `mirror` and `admin`. A module can be switched off for the whole instance,
served on its own endpoint, and restricted per user, so an agent gets exactly the features it
needs. See [Modules](modules.html).

## Knowledge base and audit

Markdown pages live in git. The indexer syncs them into Redis incrementally and searches by
meaning and by exact pattern. Writes go through one audited write point; every commit carries a
`Written-by: <user>` trailer.

The audit database retains administrative and knowledge-base actions, client activity and
time-boxed administration grants. It does not store knowledge-base or credential values.

## Four ways in

- **MCP**, for agents: one combined endpoint or one endpoint per module.
  [Connect a client](clients.html).
- **REST**, for scripts and deployments: `POST /v1/tools/<name>` runs any visible tool. See
  [Use it from CI](ci.html).
- **Command line**: `rmctl` for every tool and administration command. See the
  [CLI reference](reference-cli.html).
- **Web GUI**: `/ui`, for people. See [Web GUI](gui.html).

rustyMind does not run your embeddings model, does not host your git server, and does not replace
a password manager for people. Keep credential values in your secret manager; rustyMind stores
knowledge and operational metadata.
