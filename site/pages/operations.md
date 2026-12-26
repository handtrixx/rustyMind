---
title: Operations
nav: operate
order: 20
description: Run rustyMind in production - reverse proxy, backups, restore drills, upgrades and monitoring.
---
# Operations

## Reverse proxy and hosts

Run rustyMind behind a reverse proxy that terminates TLS. Tell it the public name with
`ALLOWED_HOSTS` (comma separated, `host` or `host:port`; a host without a port matches any
port). Requests with another `Host` header get a 403.

To keep the vault off the public name, publish a second name that only your private network
can reach and set both:

```bash
ALLOWED_HOSTS=kb.example.com,vault.internal.example.com
VAULT_HOSTS=vault.internal.example.com
```

Then the knowledge base answers on both names and the vault only on the internal one; a vault
request to `kb.example.com` gets a 403 saying the vault is not served on that host.

`ADMIN_HOSTS` does the same for the `admin` module (user management, audit log, configuration).
It falls back to `VAULT_HOSTS` when empty, so the line above already protects both. The web GUI
at `/ui` is served on every allowed host, but the calls it makes follow these rules, so on the
public name it shows the knowledge base and nothing else.

## Reaching the vault from anywhere

A private route (`VAULT_HOSTS`, `ADMIN_HOSTS`) is one option, not a requirement. To serve the vault
and the web GUI on a public name, combine these: TLS at the reverse proxy; [OpenID Connect
sign-in](oidc.html) with multi-factor authentication at your identity provider for people; tokens for
machines; the failed-authentication throttle (`AUTH_FAIL_LIMIT`); a proxy that passes the real client
address in `X-Forwarded-For` (and `TRUSTED_PROXIES` naming it); a `SESSION_SECRET` so sessions survive a
restart; and `OIDC_STEPUP_SECONDS` so a stolen session cannot show secrets for long.

For user management, prefer an identity rule to a network rule: `ADMIN_REQUIRE_SESSION=true` makes the
admin module available only to a signed-in session (password and second factor at the provider, a
recent login for each risky action), whatever network the person is on. Tokens can still read the admin
module, and an operator token can change things while an admin has elevated it (see
[Administering rustyMind](admin.html)). An address range
(`ADMIN_ALLOWED_CIDRS`) or a private host name (`ADMIN_HOSTS`) can be added on top. See [Who may
administer, and from where](security.html#who-may-administer-and-from-where).

## Choosing what an instance serves

The choices an operator makes are [settings you change while it runs](settings.html), not environment
variables: `rmctl config set MODULES kb-read` limits the instance to some [modules](modules.html), for
example a read-only knowledge-base server (a restart applies it). `UI_ENABLED=false` removes the web GUI. Check the result with
`rmctl modules` and, as an admin, the Settings page or `rmctl config`.

## Managing users from the service

Mount the registry read-write to create users and rotate tokens through the GUI, `rmctl users`
or the admin tools, and keep the `admin` module on a private host. With the read-only mount
the quickstart uses, the same calls fail with a message that says why. See
[Users and tokens](users.html).

## Backups

The vault is a SQLite database in WAL mode, so a plain file copy can be torn. Take a
consistent snapshot with the helper:

```bash
python3 tools/ops/vault-backup.py --db ./data/vault.sqlite3 --users ./users.json --dir ./backup --keep 14
```

Each run writes a snapshot of the database, a copy of the registry, and a manifest with their
SHA-256 sums, checks the snapshot with `PRAGMA integrity_check`, prunes to the newest `--keep`
sets and updates a `LAST-OK` timestamp you can monitor. Run it from your scheduler a few times a
day, before your regular volume backup.

The registry is part of the backup because wrapped keys are useless without the tokens in it,
and for the same reason **the backup directory is as sensitive as the secrets**. Send it only
to encrypted storage.

For the in-memory KB backend, back up both `KB_MEMORY_PATH` and the `KB_ENCRYPTION_KEY` secret.
The encrypted snapshot cannot be recovered without its key. Optional Markdown Git exports are
plaintext and need their own access controls; they are not a substitute for the encrypted backup.

A memory-mode migration from Gitea is an explicit admin-only `kb_mirror` call with
`operation: "import"`; it is not a startup side effect. Back up the current snapshot and key first,
and treat production cutover as a separate approved change with its own verification and rollback.

## Restore drill

A backup you have not restored is a hope. The drill boots a throwaway instance from a
snapshot and compares what it serves with the live vault, entry by entry, using fingerprints
(values stay in memory):

```bash
python3 tools/ops/vault-restore-drill.py --backup-dir ./backup --live-url http://127.0.0.1:8000 \
  --live-users ./users.json --image rustymind:latest
```

It checks the manifest sums, starts the instance with its own Redis on a private network,
verifies that every principal in the backed-up registry can read, and exits non-zero on any
difference. Pass the **new** image before an upgrade to rehearse it: the snapshot of your
current data must open under the new version and still match.

## User, file ownership and time zone

Four container variables decide who the service is and which clock it uses. They are plumbing, read
before the service starts, so they are environment variables (in `.env`, or `environment:` in compose)
and not run-time settings.

| Variable | Default | Meaning |
|---|---|---|
| `PUID`, `PGID` | `1000`, `1000` | the numeric user and group the service runs as, and the owner of the files it creates in `data/` |
| `UMASK` | `022` | the mode of new files: `022` gives 644, `027` keeps others out (640), `077` is private (600) |
| `TZ` | `UTC` | an IANA time zone such as `Europe/Berlin`: log lines, audit timestamps and knowledge-base write dates |
| `CHOWN_DATA` | `true` | on start, give everything in the data directory (`DATA_DIR`, default `/data`) to `PUID:PGID`, so a fresh bind mount needs no manual `chown`; `false` leaves ownership alone |

How it works: the container starts as root only for this set-up, then drops to `PUID:PGID` before the
service runs. It refuses to run as root (`PUID=0`), and refuses to start on a time zone the image does
not know or a malformed `UMASK`, instead of quietly falling back. `users.json` is mounted read-only
and is mode 600 as the quickstart says, so it must belong to `PUID` (or be readable by it).

If your platform sets the user itself (`user:` in compose, `--user` in `docker run`, a Kubernetes
`runAsUser`), the container starts as that user: the service simply runs as it, `PUID`, `PGID` and
`CHOWN_DATA` are ignored, and you give the volume to that user yourself. `TZ` and `UMASK` still apply.

To see what is in force, look at `runtime` in `admin_config` (also on the Settings page) or at the
`running as` line in the container log: user id, group id, time zone and the UTC offset.

Audit timestamps are stored with their offset. Changing `TZ` later affects new rows only; old rows keep
the offset they were written with, and the audit log is ordered by when each row was written, not by the
text of the timestamp.

## Upgrades

1. Take a fresh snapshot and run the drill with the new image.
2. Keep the current image tagged so you can go back.
3. Build the new image and recreate only the `rustymind` service. Redis keeps its index.
4. Check `/healthz`, one search, and one vault read.

Schema changes to the vault database are additive; an older image still opens a database that
a newer one has migrated.

## Monitoring

- `/healthz` returns `ok` without authentication; use it for liveness.
- Alert when the backup's `LAST-OK` is older than your schedule allows.
- `semantic_status` (admin) shows index counters and which users were active recently; the
  Dashboard of the web GUI shows the same.
- `rmctl audit` and the Audit page list who changed what in the vault and the registry.
- The container log has one `access` line per request with the user name.

## Client binaries

`tools/ops/build-clients.sh` cross-builds `rmvault` and `rmctl` as static Linux binaries for
x86-64 and arm64, and for macOS on Apple silicon, into `dist/` with a `SHA256SUMS` file.
