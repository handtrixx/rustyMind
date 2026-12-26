---
title: Operations
nav: operate
order: 20
description: Run rustyMind in production - reverse proxy, audit backups, upgrades and monitoring.
---
# Operations

## Reverse proxy and hosts

Run rustyMind behind a reverse proxy that terminates TLS. Tell it the public name with
`ALLOWED_HOSTS` (comma separated, `host` or `host:port`; a host without a port matches any
port). Requests with another `Host` header get a 403.

To keep the kb mirror off the public name, publish a second name that only your private network
can reach and set:

```bash
ALLOWED_HOSTS=kb.example.com,mirror.internal.example.com
MIRROR_HOSTS=mirror.internal.example.com
```

`VAULT_HOSTS` is accepted only as a legacy alias for `MIRROR_HOSTS`.

`ADMIN_HOSTS` does the same for the `admin` module (user management, audit log, configuration).
It falls back to `MIRROR_HOSTS` when empty. The web GUI at `/ui` is served on every allowed host,
but the calls it makes follow these rules.

`MIRROR_ALLOWED_CIDRS` (`VAULT_ALLOWED_CIDRS` legacy alias) and `ADMIN_ALLOWED_CIDRS` add client
address rules. Behind a proxy that hides the real address, use signed-in sessions instead of
trying to trust a forwarded address.

## Backups

The audit database is SQLite in WAL mode, so a plain file copy can be torn. Take a consistent
snapshot with the helper:

```bash
python3 tools/ops/vault-backup.py --db ./data/vault.sqlite3 --users ./users.json --dir ./backup --keep 14
```

The filename is retained for cron compatibility. The helper snapshots only audit history,
client activity, administration grants, `users.json` and `settings.json`; it does not read vault
entry or key tables. It verifies `PRAGMA integrity_check` and writes a manifest with hashes and
row counts. The backup contains tokens, so store it only in encrypted storage.

Test restoration before relying on a backup: open the snapshot read-only, run the integrity
check, and verify that a throwaway instance can authenticate with the backed-up registry.

## Upgrades

1. Back up `users.json`, the audit database and `settings.json`.
2. Keep the current image tagged so you can go back.
3. Build the new image and recreate only the `rustymind` service. Redis keeps its index.
4. Check `/healthz`, one search, `semantic_status`, and one administrative read.

Database changes are additive. An older image may not understand a newer audit schema, so keep
the rollback image and backup until verification is complete.

## Monitoring

- `semantic_status` (admin) shows index counters, last sync, last error and which users were
  active recently; the Dashboard of the web GUI shows the same.
- `rmctl audit` and the Audit page list administrative and knowledge-base changes.
- The container log has one `access` line per request with the user name, never the token.
- The healthcheck is `GET /healthz`; Redis has its own healthcheck and a 512 MiB memory limit in
  the supplied compose files.

## Client binaries

`tools/ops/build-clients.sh` cross-builds `rmctl` as static Linux binaries for x86-64 and arm64,
and for macOS on Apple silicon, into `dist/` with a `SHA256SUMS` file. The service image also
contains `rmctl`; there is no separate vault client.
