---
title: Security model
nav: operate
order: 10
description: What rustyMind protects against, what it does not, and how to deploy it safely.
---
# Security model

This page states what rustyMind guarantees and where those guarantees stop. Read it before
exposing the service or distributing tokens.

## What is secret

- **`users.json` is the master secret.** It contains every bearer token in plaintext. Anyone who
  obtains it can authenticate as those users. Keep it mode 600, back it up only to encrypted
  storage, and never commit it.
- **The audit database contains metadata, not credential values.** Audit rows hold user names,
  actions, namespaces and targets; client activity holds addresses and user agents. Knowledge-base
  and credential values are not written to audit rows or logs by design.
- **The knowledge base is not automatically public or private.** Its visibility comes from the
  git repositories, your read scopes and the hosts you publish. Treat page contents accordingly.

The old encrypted-vault module has been removed. The remaining trust boundary is the registry:
the server holds every token, so protect it like the master secret.

## Network and host rules

- `/healthz`, static web GUI files and sign-in routes `/auth/*` need no bearer token.
- `ALLOWED_HOSTS` lists the host names the service answers to; other `Host` headers get a 403.
- `MIRROR_HOSTS` restricts the kb git mirror. `VAULT_HOSTS` is accepted only as a legacy alias.
- `ADMIN_HOSTS` restricts the admin module (users, tokens, audit, configuration) and falls back
  to `MIRROR_HOSTS` when empty.
- `MIRROR_ALLOWED_CIDRS` (`VAULT_ALLOWED_CIDRS` legacy alias) and `ADMIN_ALLOWED_CIDRS` restrict
  those modules to client addresses in the listed ranges.
- Terminate TLS in front of the service. Tokens travel in authorization headers and request
  bodies, so never expose it over plain HTTP outside localhost.

## Authentication and throttling

Bearer tokens are 64-character random values checked against the registry. Failed authentications
are throttled per client address. `TRUSTED_PROXIES` determines whether the service believes
`X-Forwarded-For`; the reverse proxy must set that header itself and not pass on one a client sent.
A limit at the proxy in addition is still sensible; this one is a second line.

## OpenID Connect for people

A session cookie is signed with `SESSION_SECRET`, HttpOnly, SameSite=Lax and, behind HTTPS,
`Secure` with the `__Host-` prefix. A session works on `/v1/*` only, never on the MCP endpoints.

- Identities are mapped to registry users with `sub:<subject>` or a verified `email:<address>`;
  otherwise the login is refused and audited.
- The session acts as that registry user, with that user's modules and scopes. OpenID Connect
  changes how a person proves identity, not the registry's trust model.
- **Step-up** is required for changing access or minting access: rotating tokens, managing users,
  changing security settings and running the mirror. It lasts `OIDC_STEPUP_SECONDS` (default 10
  minutes) after the person last authenticated at the provider.
- `ADMIN_REQUIRE_SESSION` can require a signed-in session for admin changes. Tokens may still read
  the admin module; changing things needs a session or an active elevation.
- Multi-factor authentication is the provider's job. `OIDC_REQUIRE_AMR` and `OIDC_REQUIRE_ACR`
  let the server refuse a login whose ID token does not say it used one.

## Writing and scanning

Knowledge-base writes go through one audited write point. The scanner that blocks secret-shaped
content uses patterns; it reduces accidents and does not guarantee detection. Do not treat it as
a substitute for reviewing page contents or using a proper secret manager for credentials.

## Backups and recovery

Back up `users.json` and the audit database together only to encrypted storage. The audit backup
helper takes a consistent SQLite snapshot and checks its integrity; it does not include vault
entry or key tables. Test restoration before you rely on a backup.

## Who may administer, and from where

An operator may use operational admin tools, but with `ADMIN_REQUIRE_SESSION` it can change things
only while an administrator has granted a time-boxed **elevation**. Operators are not admins and
do not receive full read scope. Use narrow modules, collections, write repositories and bundles
for every agent token.
