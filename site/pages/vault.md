---
title: Vault
nav: use
order: 40
description: Store, version, restore, deliver and rotate secrets with the rustyMind vault.
---
# Vault

The vault is a per-user encrypted key/value store with history. It is meant to replace
scattered `.env` files, not people's password managers.

## Entries and namespaces

An entry is addressed as `namespace/key`. A namespace is a boundary of access: whoever can
unwrap the namespace's data key can read all its entries. Typical layouts are one namespace
per project (`proj-web`), one for shared values (`global`), and one per user.

Namespace names may not contain `/`. Names and keys are 1 to 128 printable characters.

```bash
printf '%s' "$VALUE" | rmvault put proj-web DB_PASSWORD --tag db --consumer web/.env
rmvault get proj-web DB_PASSWORD
rmvault list proj-web
```

## Metadata

Each entry can carry **metadata**, stored in plaintext because it drives filtering and
inventory: `tags`, a `status` of `active` or `retired`, a list of `consumers`, a `note`, and
for files a `file_name` and `file_mode`. **Never put a secret into metadata.** Retired entries
are skipped when you fetch, unless you ask for them.

## Versions

Every real change keeps the previous state. The last ten previous versions of each entry are
kept, and deleting an entry keeps its last state.

```bash
rmvault history proj-web DB_PASSWORD
rmvault restore proj-web DB_PASSWORD 1
```

Restoring makes the old value current **as a new version**; history is never rewritten.
Storing the same value again changes nothing and creates no version. History shows a
fingerprint for each version (the first 12 hex characters of the SHA-256 of the value), never
the value, so you can compare two versions or a migrated copy without printing a secret.

## Files

Some credentials are files: a private key, a JWT secret. Store them as `kind=file` entries
(up to 1 MiB):

```bash
rmvault put proj-web tls-key --file tls.key --mode 0600 < ./tls.key
rmvault fetch --ns proj-web --files-dir /run/secrets/web
```

The value is stored as base64; `fetch` writes the exact bytes with the stored mode, created
private from the first byte and replaced atomically.

## Delivering secrets to a deployment

| Command | Use it for |
|---|---|
| `rmvault fetch --ns a,b --env-out PATH` | Write an environment file Docker Compose reads back byte for byte. |
| `rmvault exec --ns a,b -- CMD ARGS` | Run a command with the entries in its environment. |
| `rmvault render --template F --out F` | Fill `{{vault:NS/KEY}}` placeholders in a config file. |
| `rmvault diff-env --ns a,b --env-file PATH` | Compare an existing env file with the vault by key name. |

`fetch` and `exec` are **strict**. If a namespace cannot be read, or an entry does not
decrypt, they fail and write nothing, so a deployment never starts with half its secrets.
Later namespaces in `--ns` override earlier ones, and the override is reported.

`diff-env` prints key names only (`same`, `DIFFERS`, `missing-in-file`, `only-in-file`) and
exits 3 when anything differs. Use it before switching a project to vault-generated files and
afterwards as a drift check.

A note on environment files: container runtimes keep the environment of a container in their
own metadata. Delivering through a file removes plaintext from your project folders, git and
backups, but not from the runtime's inspection output. Files mounted from memory-backed
storage do not have that limit.

## Moving an existing `.env` into the vault

`rmvault import` creates one entry per `KEY=value` line of a dotenv file. It refuses empty values,
verifies every entry by fingerprint after writing it, can be repeated safely, and `--dry-run`
shows the plan by key name only. `rmvault diff-env` then proves, by key name and never by value,
that the file and the vault agree (exit code 3 on any difference). `rmvault fetch --env-out -`
writes the entries back as an environment file when you need one.

```bash
rmvault import --ns app --env-file ./.env --dry-run
rmvault import --ns app --env-file ./.env --tag app
rmvault diff-env --ns app --env-file ./.env
```

The vault tools belong to the `vault` module. In the [web GUI](gui.html) the Vault page lists
entries, shows or copies a value, edits, restores older versions and grants access. From a pipeline
see [Use it from CI](ci.html).

## The vault REST API

`rmvault` and the web GUI use these routes; you can call them directly from any language. All need
`Authorization: Bearer <token>`, answer JSON, and map a missing namespace grant to 403. They follow
the `vault` module's rules, including `VAULT_HOSTS`.

| Route | Purpose |
|---|---|
| `GET /v1/vault/entries?ns=a,b&tag=T&prefix=P&retired=1` | the entries with their values; with `ns` it is strict (an unreadable namespace is a 403) |
| `POST /v1/vault/entry` | create or change an entry: `namespace`, `key`, `value`, optional `no_mirror` and `meta` |
| `DELETE /v1/vault/entry` | delete an entry: `namespace`, `key` (its last state stays in the history) |
| `GET /v1/vault/history?ns=N&key=K` | the versions of an entry, with fingerprints and who changed them |
| `POST /v1/vault/restore` | make an older version current: `namespace`, `key`, `version` |
| `POST /v1/vault/rewrap` | token rotation in two phases: `user`, `action` (`stage`, `commit` or `abort`) and, for `stage`, `new_token`; admin only |

Without `namespace` (or `ns`) the user's own namespace is used. The same operations are also
available as the `vault_*` tools through `POST /v1/tools/<name>`, which is what
[CI scripts](ci.html) usually want.

## Granting access

```bash
rmctl vault grant proj-web ci      # admin: wrap the namespace key for user ci
rmctl vault revoke proj-web ci
```

## Rotating a user's token

With a read-write registry the service does the whole procedure itself: `rmctl users rotate <name>`
or the Rotate button on the Users page of the [web GUI](gui.html) (see
[Users and tokens](users.html)). On a read-only registry mount, use the helper below.

Changing a token has to keep that user's namespaces readable. The rotation helper does it in
two phases so there is no window in which the user is locked out:

```bash
python3 tools/ops/rotate-token.py agent-a --users-file ./users.json --url http://127.0.0.1:8000 --admin admin
```

It re-wraps every namespace key the user holds for the new token (stage), rewrites
`users.json` in place, promotes the new copies (commit), and verifies that the new token works
and the old one is rejected. On any failure before the commit it restores the file and drops
the staged copies. It never prints a token.

## Optional mirror to Vaultwarden

`VAULTWARDEN_MIRROR_*` enables a one-way copy of the vault into a Vaultwarden organisation, as
a human-readable view and an independent copy. It writes **plaintext** into Vaultwarden;
opt single entries out with `--no-mirror`. The mirror account must have two-factor login
disabled because it uses the password grant. See the [security model](security.html).
