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

- Every request needs a bearer token; `/healthz` is the only unauthenticated route.
- `ALLOWED_HOSTS` lists the host names the service answers to; other `Host` headers get a 403.
- `VAULT_HOSTS` additionally restricts the vault (the REST routes and the `vault_*` tools) to a
  subset of those hosts. Serve the knowledge base on a public host if you must, and the vault
  only on a host that is reachable from a private network.
- Terminate TLS in front of the service. Tokens and secret values travel in request bodies and
  headers, so never expose it over plain HTTP outside localhost.
- The server does not rate-limit login attempts; put a proxy with limits in front if it is
  reachable from the internet.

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
