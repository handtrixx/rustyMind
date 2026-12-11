# Changelog

All notable changes to rustyMind are listed here, newest first. Versions follow Cargo
(`0.x`: the interface may still change between minor versions).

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
