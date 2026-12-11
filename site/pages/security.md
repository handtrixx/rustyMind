---
title: Security model
nav: operate
order: 10
description: What the rustyMind vault protects against, what it does not, and how to deploy it safely.
---
# Security model

This page states what rustyMind guarantees and where those guarantees stop. Read it before
you put real secrets in the vault.

## How secrets are protected

- Each namespace has a random 32-byte **data key**. Values are encrypted with
  ChaCha20-Poly1305, and the namespace and key are bound into every ciphertext, so a value
  cannot be moved to another entry undetected.
- The data key is stored **wrapped** for each user who may use the namespace. The wrapping key
  is derived from that user's API token with HKDF-SHA256. In effect, the token is the
  decryption token.
- The vault database stores only ciphertext and wrapped keys. Values, tokens and keys are
  never written to logs or to the audit tables; audit rows hold the user, the action and the
  names involved.
- Versions keep ciphertext too, so history does not weaken any of the above.
- Everything at rest uses symmetric 256-bit primitives. They are not affected by attacks on
  public-key cryptography, and a quantum attacker gains at most a quadratic speed-up against
  them, which leaves roughly 128 bits of security.

## The trust caveat

**The server can decrypt everything it serves.** The user registry contains every token in
plaintext, and the service reads it. So anyone who obtains both the registry file and the
vault database can decrypt the vault; an admin can also read any namespace through the
service. The design protects against a stolen database on its own, against one client reading
another client's namespaces, and against secrets leaking into logs. It does **not** protect
against a compromised server or a stolen registry together with the database.

Practical consequences:

- Treat `users.json` as the master secret. Keep it mode 600, back it up only to encrypted
  storage, and keep it separate from where the vault snapshots go if you can.
- A vault snapshot plus a registry copy decrypts everything. Handle backups accordingly.
- A planned upgrade path moves key wrapping to client-held keys; it is a re-wrap of the data
  keys and would not change stored values.

## Network exposure

- Every request needs a bearer token, or on `/v1/*` a session from [OpenID Connect sign-in](oidc.html).
  `/healthz`, the static web GUI files and the sign-in routes `/auth/*` need none.
- `ALLOWED_HOSTS` lists the host names the service answers to; other `Host` headers get a 403.
- `VAULT_HOSTS` additionally restricts the vault (the REST routes and the `vault_*` tools) to a
  subset of those hosts. Serve the knowledge base on a public host if you must, and the vault
  only on a host that is reachable from a private network.
- `ADMIN_HOSTS` restricts the `admin` module (users, tokens, audit, configuration) the same way,
  and falls back to `VAULT_HOSTS` when it is empty.
- Terminate TLS in front of the service. Tokens and secret values travel in request bodies and
  headers, so never expose it over plain HTTP outside localhost.
- Failed authentications (a wrong token, a refused sign-in) are counted per client address.
  After `AUTH_FAIL_LIMIT` of them within `AUTH_FAIL_WINDOW_SECONDS` the address gets 429 with a
  `Retry-After` header, even with a valid token. The address is the first `X-Forwarded-For` hop,
  so the reverse proxy must set that header itself and not pass on one a client sent. A limit at
  the proxy in addition is still sensible; this one is a second line.
- A vault that is reachable from the internet is protected by the token (a 64-character random
  value), the throttle above, TLS, and, for people, an identity provider's sign-in with MFA. See
  [Sign in with OpenID Connect](oidc.html) for what that adds and what it does not.

## Modules and administration

- Every tool belongs to exactly one [module](modules.html). One function decides whether a call is
  allowed, and the MCP endpoints, the REST door and the web GUI all use it, so they cannot
  disagree. It checks, in order: the tool exists, its module is enabled (`MODULES`), the endpoint
  serves it, the user may use the module (and is an admin where the module requires it), and the
  request's host is allowed for the module.
- `tools/list` shows a user only what they may call, and a call to anything else is refused.
- The `admin` module can create users and rotate tokens, so it can mint access. It needs a
  writable registry; with the default read-only mount it cannot change anything. Enable the
  writable mount only where you need it, and put the module on a private host with
  `ADMIN_HOSTS`.
- User management refuses to leave the registry without an admin, and a token is returned once,
  in the response that creates or rotates it; `admin_users` shows only a fingerprint.
- Audit rows are written for user creation, change, rotation and deletion, with the names
  involved and never a token.

## File distribution

- The `dist` module is read-only and serves paths of git repositories that the operator named in
  `DIST_BUNDLES`; a user sees only the bundles in their `bundles` list (empty means all).
- It serves regular files only. Symbolic links and special files are listed as skipped, files above
  `DIST_MAX_FILE_BYTES` are skipped rather than truncated, and a bundle above `DIST_MAX_BUNDLE_BYTES`
  is an error, so a host never syncs half of one.
- Modes are normalised to `0644` or `0755`; setuid and group or world write bits are never served.
- The client does not trust the server for paths: `rmctl sync` rejects any manifest path that is
  absolute or contains `..`, refuses to write through a symbolic link, verifies the sha256 of every
  file before writing it, writes through a temporary file and a rename, and deletes only files it
  wrote itself in an earlier sync.
- A bundle is code and instructions that your hosts and agents will act on. Whoever can push to the
  repository decides what they receive, so protect the branch like a deployment branch.

## Who may administer, and from where

A host name is a weak way to protect user management: it says nothing about who is asking, and it
does not exist for an app that other people install on a public name. These rules look at who and
where instead. They are settings (see [Change settings at run time](settings.html)), and all of them
are optional:

- **`ADMIN_REQUIRE_SESSION`**: the admin module accepts only a signed-in [OpenID Connect
  session](oidc.html), not a token. Then administering needs the identity provider's login, with
  whatever second factor you require there, and a recent authentication for every risky action. Tokens
  keep working for everything else (knowledge base, vault, files), so agents and deployments are not
  affected. It can be switched on only from a signed-in session on a server where sign-in is
  configured, so you cannot lock yourself out by switching it on; the way out if the identity
  provider is ever unavailable is to remove the key from the settings file by hand. Tokens may still
  *read* the admin module (users, audit, settings), and an **operator** token may change things while a
  signed-in admin has granted it a time-boxed **elevation**: operations, not authority, see
  [Administering rustyMind](admin.html).
- **`ADMIN_ALLOWED_CIDRS`** and **`VAULT_ALLOWED_CIDRS`**: the admin module, or the vault and the
  mirrors, are served only to client addresses in these ranges (`203.0.113.0/24`, `2001:db8::/32`, a
  single address). A change that would exclude the address you are making it from is refused.
- **`TRUSTED_PROXIES`**: the client address is the socket peer, unless the peer is one of these
  proxies, in which case it is the first `X-Forwarded-For` hop. The default (`loopback,private`: this host
  and the private network ranges) covers a reverse proxy on the same host or network. Anyone else cannot make the
  server believe an address by writing that header. The address feeds the throttle, the access log and
  the ranges above. Behind a proxy that hides the real address (for example a TCP forwarder), every
  client looks like the proxy; use the session rule there instead of address ranges.
- **`ADMIN_HOSTS`** and **`VAULT_HOSTS`**, the host-name rules, stay available for setups that prefer a
  private name.

The checks run in the same place for every door: MCP, the REST door and the web GUI. A tool a caller may
not use is not listed to them either.

## Run-time settings

- Changing a setting is an admin action (`admin_setting_set`, `admin_setting_unset`). It needs the
  `admin` module, an admin user (or an elevated operator, for the settings that do not decide who gets
  in), the admin host rules, and for a session a recent authentication
  (step-up), like managing users.
- The whole configuration is validated before a change is saved, so a bad value cannot be stored. A
  change that would remove the admin module from the host it is made on is refused.
- The settings file is mode 600 and holds no secrets; secrets are not settings and are never shown.
  Changes are audited by name, not by value. Whoever can write the file on the host can change the
  settings, so protect it like the registry.

## OpenID Connect sign-in

- The flow is the authorization code flow with PKCE (S256), `state` and `nonce`. The ID token is
  verified for signature (RS256, ES256 or PS256, against the issuer's published keys), issuer,
  audience, expiry and nonce. Other algorithms, including `none` and HMAC, are refused.
- A login never creates anyone. The identity must be listed in a registry user's `oidc` field
  (`sub:<subject>`, or `email:<address>` when the provider marked it verified); otherwise it is
  refused and audited. The session then acts as that user and has that user's modules, scopes and
  vault access.
- The session cookie is signed with `SESSION_SECRET`, HttpOnly, SameSite=Lax and, behind HTTPS,
  `Secure` with the `__Host-` prefix. A session works on `/v1/*` only, never on the MCP endpoints.
  A state-changing request must carry the session's CSRF value and, when the browser sends an
  `Origin`, the origin must be the host that was addressed.
- Showing a secret, changing who can read one, rotating a token and managing users need a recent
  authentication (`OIDC_STEPUP_SECONDS`): after that window the GUI sends you back to the provider
  with `prompt=login`. Token clients are not affected.
- The server still holds every token (see the trust caveat above), so a session acts through the
  registry user's token. OpenID Connect changes how a person proves who they are, not how the
  vault is encrypted.
- Multi-factor authentication is the provider's job. `OIDC_REQUIRE_AMR` and `OIDC_REQUIRE_ACR` let
  the server refuse a login whose ID token does not say it used one; they only help when your
  provider puts those claims in the token.

## The web GUI

- The files are served without authentication and carry no data; every value comes from a call
  the visitor makes with their own token.
- The GUI sets a Content-Security-Policy that allows only its own scripts and styles and no
  framing or external connections, and the code never inserts markup from data. A test in the
  repository fails if inline script, `innerHTML` or an external reference appears in the assets.
- The token lives in the browser tab's session storage and is sent in a header. Anyone who can run
  script in that origin could read it; this is why the policy is strict and why you should serve
  the GUI only over HTTPS.
- Turn it off with `UI_ENABLED=false`.

## Accountability

Each authenticated request is logged with the name of the user, method, path, client address
and user agent, and a rejected request is logged with a short fingerprint of the presented
token, never the token. A persistent activity table records the first and last time each
registry entry was used; admins can read it through `semantic_status`. Use it to see which
tokens are still in use before you retire them.

## Limits to plan around

- One process and one SQLite file. There is no clustering; protect the data directory with
  backups.
- Value size is limited to 1 MiB, metadata to 4 KiB, history to the last ten versions.
- The Vaultwarden mirror writes plaintext and requires an account without two-factor login.
- The scanner that blocks secret-shaped content in knowledge-base writes uses patterns; it
  reduces accidents and does not guarantee detection.
- Reporting a vulnerability: open a private security advisory on the GitHub repository.
