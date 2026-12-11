---
title: Quickstart
nav: start
order: 10
description: Run rustyMind with Docker, create a user, store a first secret and search a first page.
---
# Quickstart

This page takes you from nothing to a running service with a user, a stored secret and a
searchable knowledge base. It uses the `compose.yml` in the repository: rustyMind plus its
own Redis 8, listening on `127.0.0.1:8000`.

## What you need

- Docker with the Compose plugin.
- A Gitea instance and a repository of Markdown pages (the knowledge base), plus a token
  that can read it.
- An embeddings endpoint that speaks the OpenAI `/v1/embeddings` API and serves a
  768-dimension embeddinggemma-300m model (llama.cpp, vLLM and Ollama all work).

The vault works without any of the last two. If you only want the vault, set dummy values
for `GITEA_TOKEN` and `GIT_REPOS`; the indexer will log that it cannot reach them.

## 1. Get the code and configure it

```bash
git clone https://github.com/handtrixx/rustyMind.git
cd rustyMind
cp .env.example .env
chmod 600 .env
```

Edit `.env`: set `GITEA_URL`, `GITEA_TOKEN` (read access), `GIT_REPOS` (for example
`acme/kb-main`) and `EMBED_URL`. The [configuration reference](reference-config.html) lists
every variable.

## 2. Create the users registry

Every client gets its own token. The registry is a JSON file that contains those tokens, so
it is a secret: create it on the host and never commit it.

```bash
python3 - <<'PY'
import json, secrets
users = {"users": [{"name": "admin", "token": secrets.token_hex(32), "admin": True}]}
json.dump(users, open("users.json", "w"))
PY
chmod 600 users.json
mkdir -p data
```

The container starts as root only to hand `data/` to the service, then runs it as `PUID:PGID` (default
1000:1000). If your user is not 1000, put `PUID=$(id -u)`, `PGID=$(id -g)` and your `TZ` (for example
`Europe/Berlin`) in `.env`; see [Operations](operations.html#user-file-ownership-and-time-zone). It reads
`users.json` through a read-only mount, so that file must belong to that user. To create
users and rotate tokens later from the web GUI or `rmctl`, mount it read-write instead (see
[Users and tokens](users.html)).

## 3. Start

```bash
docker compose up -d --build
curl -s http://127.0.0.1:8000/healthz
```

The second command prints `ok`. The first sync of your repository starts at once; follow it
with `docker compose logs -f rustymind`.

## 4. Store and read a secret

Install the clients from a release build or build them (`./run build`), then:

```bash
export RUSTYMIND_URL=http://127.0.0.1:8000
export RUSTYMIND_TOKEN="$(python3 -c 'import json; print(json.load(open("users.json"))["users"][0]["token"])')"

printf '%s' 'correct horse battery staple' | rmvault put app DB_PASSWORD --tag db
rmvault get app DB_PASSWORD
rmvault history app DB_PASSWORD
```

`put` reads the value from standard input, never from the command line, so it does not end
up in shell history or the process list.

## 5. Search the knowledge base

```bash
rmctl status
rmctl search "how do we rotate the database password"
```

`status` shows how many pages are indexed. `search` returns the best matching pages with a
snippet, ranked by meaning and keywords together.

## 6. Deliver a secret to a deployment

```bash
rmvault fetch --ns app --env-out ./app.env
docker compose --env-file ./app.env up -d
```

`fetch` writes an environment file that Docker Compose reads back exactly, mode `0600`, and
writes nothing at all when a namespace cannot be read.

## 7. Look around in the browser

Open `http://127.0.0.1:8000/ui/` and sign in with the admin token. The Dashboard shows which
[modules](modules.html) the server offers, the Knowledge base page searches, and the Tools page
runs any tool from a form. See [Web GUI](gui.html).

## 8. Connect an agent

Point your MCP client at `http://127.0.0.1:8000/mcp` with the header
`Authorization: Bearer <token>`. [Connect a client](clients.html) has the exact settings for
Claude Code and Zed, and [Use it from CI](ci.html) covers scripts and pipelines.

## Next

- [Concepts](concepts.html) explains users, scopes, modules and namespaces.
- [Users and tokens](users.html) adds clients with their own limits.
- [Vault](vault.html) covers versions, files, rotation and delivery.
- [Operations](operations.html) covers reverse proxies, backups and upgrades.
