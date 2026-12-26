# Changelog

All notable changes to rustyMind are listed here, newest first. Versions follow Cargo
(`0.x`: the interface may still change between minor versions).

## Unreleased

- New: user registry entries support multiple keys and optional non-overlapping HTTP/MCP roots.
  Root subpaths and legacy `/mcp` compatibility are covered by smoke tests; user updates with
  additional keys are atomic, and listings expose fingerprints for every key without exposing values.
- Change: removed the encrypted vault module, `rmvault`, the Vaultwarden mirror, vault REST/MCP
  routes, web UI and documentation. Audit history, client activity and time-boxed elevations now
  live in `src/audit.rs` and reuse the existing SQLite file (`AUDIT_DB`, with `VAULT_DB` as a
  legacy alias).
- Change: the remaining git mirror settings are `MIRROR_HOSTS` and `MIRROR_ALLOWED_CIDRS`;
  `VAULT_HOSTS` and `VAULT_ALLOWED_CIDRS` remain compatibility aliases. Legacy `vault` entries in
  a user's module list are disabled and fail closed rather than granting every other module.

## 0.13.0

- Change: the host binding no longer gates access to host notes. Any token may read any host's note
  (`rules_get`/`host_note_get` with an explicit `host`), and any token with the `agent-config-write`
  module may write any host's note. The binding still picks the defaults: the note `rules_get`
  appends, and the host `host_note_get` returns when none is named. The rule "write only the note of
  the host your token is bound to" is now a convention carried by the tool description, the rules and
  the skills, not an enforcement. Decision 2026-12-19: one token per user, a simpler access model.

## 0.12.3

- Fix: the write path kept a page's old header block in the body and prepended a freshly rendered one, so every
  metadata update or append left a duplicate header behind (57 pages had accumulated them, up to nine stacked
  blocks on one page). `kb_update`/`kb_archive`/`kb_new` now strip all page furniture - front matter, header
  groups of both bullet styles, migration-leftover front-matter blocks - outside code fences, and render exactly
  one canonical header block. Re-saving a legacy page heals it.
- Fix: `header_fields` dropped the LAST free-text field of a header when body text followed it (a Python-parity
  quirk). On pages whose header ended with `summary`, every write silently dropped the summary, and appends
  could not restore it. Free-text values are now kept to the end of the line; the index also gains the
  summaries it used to miss.
- Fix: `kb_update`/`kb_archive`/`kb_new` resolve an id as file stem, then by `kb-id` header through the search
  index, then by stem-substring candidates verified against the parsed header. A page can now be updated by its
  kb-id even when the kb-id differs from the file name (stems carrying a random suffix), and full
  `git:<repo>:<path>` doc ids are accepted.
- Fix: `title_of` returned the raw `>-` for YAML folded/block-scalar titles; it now folds the indented
  continuation lines (spaces for `>`, newlines for `|`) and falls through to the heading when the block is
  empty.

## 0.12.2

- Fix: the bare address of an instance (`https://<host>/`) answered an empty 404, which a browser shows as a white
  page. It now redirects to the web interface at `/ui/` (temporary redirect, so a landing page can replace it
  later). When the web interface is switched off (`UI_ENABLED=false`) the root stays a 404. The smoke test checks
  the redirect, the page with its Content-Security-Policy, and the `/ui` redirect.

## 0.12.1

- Fix: the connection to Redis is replaced when it breaks. Before, one dropped connection (a Redis restart,
  a network blip, a server-side client kill) left indexing and search failing with "broken pipe" until the
  service was restarted by hand. The first call after a drop now reconnects and retries once, and the
  smoke test kills every client connection and checks that the service carries on.

## 0.12.0

- Web interface: **Rules** page (what an agent receives for a host, with its size against the 12k advice; admins
  edit the shared rules and the host notes and preview the render per host) and **Skills** page (list with
  trigger and audience, show with reference files, create, edit, add files, archive). `rules_get` and `skill`
  take `json: true` and return structured data for the interface and for scripts; the editable sources go
  only to admins.

## 0.11.0

- New module `agent-config-write`: the rules, host notes and skills change through MCP, as commits by the
  writer identity with a `Written-by` trailer, secret-scanned, visible to the next read at once. Tools:
  `rules_set` (admins), `host_note_set` (admins or the token bound to that host), `skill_put`,
  `skill_file_put` and `skill_archive`. A non-admin's skills are private to the author; shared skills and
  skills of other users are admin-only. Skill descriptions must start with "Use when" (the trigger).
  Archived skills stay in git and leave the index. The repository is not a knowledge-base write
  repository, so `kb_new` cannot write into it. `rmctl stub --host H [--out FILE]` prints or writes the fixed
  `AGENTS.md` that tells an agent to fetch its rules; its wording passed a test with two local models and
  the full tool list of the gateway.

## 0.10.0

- New module `agent-config`: the agent rules, per-host notes and skills are served over MCP from one git
  repository (`AGENT_CONFIG_REPO`, laid out as `rules/agents.md`, `hosts/<host>.md`, `skills/<name>/`),
  with no files on the hosts and no sync. Tools: `rules_get` (shared rules plus the caller's host note,
  rendered like the old `mem render`), `host_note_get`, `skill` (its description is the index of the skills
  the caller may use, generated per caller on every tool listing) and `skill_file` (reference files, paged).
  Skills can carry `audience` and `hosts` in their frontmatter; an unreachable repository is served from the
  last good copy, flagged. Users can be bound to a host (`host`, `rmctl users set --host`). `rmctl rules`,
  `host-note`, `skills` and `skill`. Tool listings are marked `Private` for caching now that they differ by
  caller.

## 0.9.1

- The client activity list ("last seen") is ordered by instant, not by the text of the timestamp: after a
  `TZ` change, rows written with different offsets no longer sort wrongly within the hour of the switch.

## 0.9.0

- Container identity and clock: set the numeric user and group (`PUID`, `PGID`, default 1000:1000),
  the file mode of new files (`UMASK`, default 022) and the time zone (`TZ`, an IANA name, default UTC;
  the image now ships tzdata). The entrypoint starts as root only to give the data directory to
  `PUID:PGID` (`CHOWN_DATA=false` to skip), then runs the service as that user. It refuses `PUID=0`, an
  unknown time zone and a malformed `UMASK` at start. A container started with `user:` / `--user` runs as
  that user as before. `admin_config` shows `runtime` (user id, group id, time zone, UTC offset) and the
  log says it at start.

## 0.8.1

- The tool list of an operator (or of an admin token while `ADMIN_REQUIRE_SESSION` is on) now includes the
  changing admin tools; calling one without a session or an elevation answers with the reason. Before, a
  client that listed tools once never learned the tools that an elevation later allows.

## 0.8.0

- Administering without an admin token: a user can be an **operator** (`"operator": true`,
  `rmctl users set --operator`, the Operator box in the GUI). With `ADMIN_REQUIRE_SESSION` on, tokens
  may now read the admin module (`admin_users`, `admin_audit`, `admin_config`, `admin_settings`), and
  changing things needs a signed-in session or a time-boxed **elevation** that an admin grants in the GUI
  (`admin_elevate`, 1 to 720 minutes, with a note; `admin_elevate_end`, `admin_elevations`,
  `rmctl elevate list|end`). An elevation grants operations, not authority: it cannot change admin or
  operator flags, OIDC identities, the settings that decide who gets in (now marked **session only**),
  rotate or delete users, re-wrap vault keys or grant elevations. Grants and every change made under them
  are audited. New page "Administering rustyMind".

## 0.7.0

- Run-time settings: the choices an operator makes (modules, write repositories, bundles, host rules,
  sign-in, throttle) live in a settings file that overrides the environment for the keys it names.
  Edit them with `rmctl config list|get|set|unset`, the Settings page of the GUI or the tools
  `admin_settings`, `admin_setting_set`, `admin_setting_unset`; the configuration is validated as a
  whole before anything is saved, most settings apply at once, `MODULES` and `UI_ENABLED` need a
  restart, a change that would lock out the host in use is refused, and hand edits of the file are
  picked up within seconds. The backup helper includes the file.
- Access model for administration without a network list: `ADMIN_REQUIRE_SESSION` (the admin module
  accepts only a signed-in OpenID Connect session, with its step-up), `ADMIN_ALLOWED_CIDRS` and
  `VAULT_ALLOWED_CIDRS` (address ranges), and `TRUSTED_PROXIES` (the client address is the socket peer,
  or the first `X-Forwarded-For` hop only when the peer is a trusted proxy; the default is the keywords
  `loopback,private`). The client address now also feeds the throttle and the access log. Settings
  changes that would lock the caller out are refused; removing a key from the settings file by hand is
  the way out. `ADMIN_HOSTS` and `VAULT_HOSTS` stay.
- Web GUI: the Settings page edits the run-time settings, one row per setting.

## 0.6.0

- New module `dist`: serves git-backed file bundles (skills, rules, configuration templates) with
  sha256 and file modes. Bundles are defined with `DIST_BUNDLES` (`name=owner/repo[:path]`), capped
  by `DIST_MAX_FILE_BYTES` and `DIST_MAX_BUNDLE_BYTES`, and granted per user with `bundles` in the
  user registry. Tools `dist_list`, `dist_manifest`, `dist_get`. Links, special files and oversize
  files are listed as skipped, never served.
- `rmctl sync <bundle> --to DIR [--dry-run] [--delete]` materialises a bundle: validates the manifest
  first, verifies every sha256, writes atomically, sets the file mode, refuses to write through
  symbolic links and deletes only files an earlier sync wrote. `rmctl bundles` lists and inspects.
  `rmctl users set --bundles`.
- Knowledge-base write point: `WRITE_REPOS` takes several repositories (`WRITE_REPO` still works),
  the write tools take an optional `repo`, and the user's `write_repos` is checked per repository.
- Knowledge-base write point: every commit ends with a `Written-by: <user>` trailer, because the git
  author is the shared writer account.
- OpenID Connect sign-in for the web GUI (`OIDC_ISSUER` and friends): authorization code flow with
  PKCE, `state` and `nonce`, ID token verification (RS256, ES256, PS256), and no auto-provisioning: an
  identity must be listed in a user's `oidc` field (`sub:` or verified `email:`). Signed HttpOnly
  session cookies (`SESSION_SECRET`), CSRF header and origin check, sessions valid on `/v1/*` only, and
  step-up: showing a secret, changing access or managing users needs a recent authentication
  (`OIDC_STEPUP_SECONDS`). Optional `OIDC_REQUIRE_AMR` / `OIDC_REQUIRE_ACR`, and `OIDC_FORCE_LOGIN` to
  make every sign-in authenticate afresh at the provider. `rmctl users set --oidc`.
- Throttle for failed authentication per client address (`AUTH_FAIL_LIMIT`,
  `AUTH_FAIL_WINDOW_SECONDS`): 429 with `Retry-After`. New audit actions `oidc-login`, `oidc-denied`,
  `oidc-logout`, `stepup-required`.
- Web GUI: a Files page, a bundles field and an OIDC identities field on the Users page, and the
  sign-in button.
- Documentation: a page for syncing files to hosts; modules, users, security and GUI pages updated.

## 0.5.0

- Modules: every tool belongs to one of `kb-read`, `kb-write`, `vault`, `mirror` and `admin`.
  Enable them per instance (`MODULES`), per endpoint (`/mcp/<module>`) and per user (`modules`
  in the user registry). One function decides every call, so MCP, REST and the web GUI agree.
- REST door: `POST /v1/tools/<name>` runs any tool; `GET /v1/me`, `/v1/modules` and `/v1/tools`
  describe what the token may use. Refusals are `{"error": ...}` with a 4xx status.
- Admin module: `admin_users`, `admin_user_set`, `admin_user_rotate`, `admin_user_delete`,
  `admin_audit`, `admin_config`; `vault_rewrap` moves into it. User management needs a writable
  registry mount and keeps at least one admin. `ADMIN_HOSTS` restricts it to chosen hosts.
- Web GUI at `/ui` (`UI_ENABLED`): dashboard, knowledge base, vault, users, audit, settings and a
  generic runner for every tool, under a strict Content-Security-Policy.
- New tool `kb_grep`: exact (regex) search over the indexed pages.
- `rmctl`: `me`, `modules`, `tools --module`, `call`, `grep`, `users`, `audit`, `config`,
  `vault history|restore|rewrap`; a tool error now exits non-zero. `rmvault`: `import` (dotenv
  into the vault, verified by fingerprint) and `fetch --env-out -`.
- Fix: rotating a user who owns no vault namespace no longer fails.
- Documentation: pages for modules, connecting clients, CI use, users and the GUI; the tool
  reference is grouped by module; the site checker now verifies every consumer path and
  the GUI assets.

## 0.4.0

- Vault: every real change keeps the previous version (last ten), with `vault_history` and
  `vault_restore`. Identical writes are a no-op. Deleting an entry keeps its last state.
- Vault: entries carry plaintext metadata (`kind`, `tags`, `status`, `consumers`, `note`,
  `file_name`, `file_mode`) and can be files (base64, up to 1 MiB).
- Vault REST: `GET /v1/vault/entries` takes `ns`, `tag`, `prefix` and `retired`. With `ns` the
  call is strict: an unknown or unreadable namespace is a 403 and an undecryptable entry an
  error. New `history`, `restore` and `rewrap` endpoints.
- Token rotation in two phases (`stage`, `commit`, `abort`) with a read-only fallback in
  between, so a user is never locked out. `tools/ops/rotate-token.py` runs the whole procedure.
- `VAULT_HOSTS` restricts the vault (REST routes and `vault_*` tools) to chosen hosts.
- Request log with the user's name, a persistent per-user activity table, and an admin view
  of it in `semantic_status` (`clients`, `clients_never_seen`). Rejected tokens are logged only
  as a short fingerprint.
- `rmvault` rewritten: `fetch`, `exec`, `render`, `diff-env`, `history`, `restore`, `fp`,
  `rewrap`, file entries, token files. Environment files are encoded so Docker Compose reads
  them back exactly.
- Backup helper (`tools/ops/vault-backup.py`) and restore drill
  (`tools/ops/vault-restore-drill.py`).
- Static client binaries for Linux (x86-64, arm64) and macOS (Apple silicon) via
  `tools/ops/build-clients.sh`.
- Fix: `semantic_status` reported 0 chunks on Redis 8.
- Documentation site, generated from the code and checked in CI.

## 0.3.0

- Optional one-way mirror from the vault to a Vaultwarden organisation.
- Optional git mirror of the knowledge-base repositories to an external remote.

## 0.2.0

- Multi-user access: a registry of users with their own tokens, read scopes, write scopes and
  an admin flag, enforced on every call.
- Encrypted vault: per-namespace data keys wrapped for each user, ChaCha20-Poly1305 values,
  grants and revokes, REST bootstrap endpoint and the `rmvault` client.

## 0.1.0

- Semantic search over a git knowledge base: Markdown pages from Gitea, heading-based chunks,
  embeddings, Redis vector and keyword search combined by rank fusion.
- Single write point for pages (`kb_new`, `kb_update`, `kb_archive`) with a secret scan, and a
  deterministic staleness report.
