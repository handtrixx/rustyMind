---
title: Vault
nav: use
order: 20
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

## Granting access

```bash
rmctl vault grant proj-web ci      # admin: wrap the namespace key for user ci
rmctl vault revoke proj-web ci
```

## Rotating a user's token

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
