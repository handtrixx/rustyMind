---
title: Quickstart
nav: start
order: 10
description: Run rustyMind with Docker, create a user and search a first knowledge-base page.
---
# Quickstart

This page takes you from nothing to a running service with a user and a searchable knowledge
base. It uses the `compose.yml` in the repository: rustyMind plus its own Redis 8, listening on
`127.0.0.1:8000`.

## Before you start

You need:

- Docker with the Compose plugin.
- A Gitea repository containing Markdown pages. Set `GITEA_URL`, `GITEA_TOKEN` and `GIT_REPOS`.
- An embeddings endpoint that speaks the OpenAI `/v1/embeddings` API and serves a
  768-dimension embeddinggemma-300m model (llama.cpp, vLLM and Ollama all work).

The indexer logs connection errors if either service is not reachable yet; the HTTP service and
its authentication still start.

## 1. Get the code and configure it

```bash
git clone https://github.com/handtrixx/rustyMind.git && cd rustyMind
cp .env.example .env && chmod 600 .env
```

Edit `.env` and set at least:

```bash
GITEA_URL=https://gitea.example.com
GITEA_TOKEN=<read token on the kb repositories>
GIT_REPOS=acme/kb-main
EMBED_URL=http://llama-embed:8080/v1/embeddings
```

## 2. Create the first user

```bash
python3 - <<'PY'
import json, secrets
json.dump({"users": [{"name": "admin", "token": secrets.token_hex(32), "admin": True}]},
          open("users.json", "w"))
PY
chmod 600 users.json && mkdir -p data
```

`users.json` contains the bearer token and is a secret file. If you are not uid 1000, also set
`PUID`, `PGID` and `TZ` in `.env`.

## 3. Start the service

```bash
docker compose up -d --build
curl -s http://127.0.0.1:8000/healthz        # ok
```

The web interface is at `http://127.0.0.1:8000/ui/`. Sign in with the admin token, or use it as
a bearer token for the REST and CLI doors.

## 4. Search from the shell

Build or copy `rmctl` into the image, then use the token from the registry without printing it:

```bash
docker cp "$(docker compose ps -q rustymind)":/usr/local/bin/rmctl ./rmctl
chmod +x ./rmctl
export RUSTYMIND_URL=http://127.0.0.1:8000
export RUSTYMIND_TOKEN="$(python3 -c 'import json; print(json.load(open("users.json"))["users"][0]["token"])')"
./rmctl status
./rmctl search "release checklist" --collection acme/kb-main --limit 5
```

`status` reports the last index sync and any sync error. Search results include the document id,
score and a snippet; archived pages are hidden unless you pass `--include-archived`.

## 5. Try the web interface

Open `http://127.0.0.1:8000/ui/`, paste the admin token, and search the knowledge base. The GUI
uses the same REST tools and the same scopes as `rmctl` and MCP.

## Next

- [Concepts](concepts.html) explains users, scopes and modules.
- [Users and tokens](users.html) adds clients with their own limits.
- [Connect a client](clients.html) configures Claude Code or Zed.
- [Operations](operations.html) covers reverse proxies, audit backups and upgrades.
