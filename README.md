# rustyMind

One searchable knowledge base for the agents and servers you run.

rustyMind is a self-hosted Rust service that puts a git-backed knowledge base behind one
authentication layer:

- **Knowledge base.** Markdown pages are indexed into Redis and searched by meaning and by
  keyword together. Agents read over MCP with per-user repository scopes; writes go through
  one audited endpoint that refuses secret-shaped content.
- **Agent rules and skills.** Rules, host notes and skills are served from one configuration
  repository, with audited changes through the write point.
- **File distribution.** `dist` serves small git-backed bundles (skills, rules and configuration
  templates) with hashes and file modes; `rmctl sync` writes them atomically.
- **Administration and audit.** Users, tokens, runtime settings, client activity and elevation
  grants are managed through the admin module. Audit rows contain names and actions, not secret
  values.
- **Optional kb git mirror.** An admin can mirror the knowledge-base repositories to a dedicated
  external remote.

It is modular and reachable four ways, all using the same code and permissions:

- **MCP** for agents: one combined endpoint or one per module (`/mcp/kb-read`, ...). Modules:
  `kb-read`, `kb-write`, `dist`, `agent-config`, `agent-config-write`, `mirror`, `admin`.
- **REST and CLI** for pipelines and servers: `POST /v1/tools/<name>` runs any tool, and `rmctl`
  runs any tool or administers users.
- **Web GUI** at `/ui`: search and edit pages, manage users and settings, inspect audit history,
  and call any visible tool.
- **Sign-in for people** with OpenID Connect, signed session cookies, CSRF protection and a
  throttle on failed logins.

Documentation: **https://handtrixx.github.io/rustyMind/**

## Quickstart

```bash
git clone https://github.com/handtrixx/rustyMind.git && cd rustyMind
cp .env.example .env && chmod 600 .env     # set GITEA_URL, GITEA_TOKEN, GIT_REPOS, EMBED_URL
python3 - <<'PY'
import json, secrets
json.dump({"users": [{"name": "admin", "token": secrets.token_hex(32), "admin": True}]}, open("users.json", "w"))
PY
chmod 600 users.json && mkdir -p data          # PUID/PGID/TZ in .env if you are not uid 1000
docker compose up -d --build
curl -s http://127.0.0.1:8000/healthz        # ok
```

The [quickstart](https://handtrixx.github.io/rustyMind/quickstart.html) continues with a first
search and client setup. Open `http://127.0.0.1:8000/ui/` with the admin token, see
[connect a client](https://handtrixx.github.io/rustyMind/clients.html) for Claude Code and Zed,
or [use it from CI](https://handtrixx.github.io/rustyMind/ci.html) for pipelines.

## Security in one paragraph

`users.json` is the master secret: it contains every bearer token. The audit database stores
metadata such as user names, actions and client addresses, not knowledge-base or credential
values. Keep the registry mode 600, back it up only to encrypted storage, and read the
[security model](https://handtrixx.github.io/rustyMind/security.html) before exposing the service.

## Development

```bash
./run lint         # cargo fmt --check + clippy, warnings are errors
./run test         # unit tests
python3 tests/smoke.py   # end-to-end smoke test in Docker (modules, REST, GUI assets, CLI, rotation)
./run site         # regenerate docs/ from site/ and the code
./run site-check   # enforce the site rules (site/RULES.md)
```

The documentation under `docs/` is generated: reference pages come from the code, and CI
fails when they drift. The rules for the site and the logic that enforces them live together
in [`site/RULES.md`](site/RULES.md) and [`tools/site_check.py`](tools/site_check.py).

## Layout

| Path | What |
|---|---|
| `src/` | the service (`rustymind`, with `src/ui/` for the web GUI) and the `rmctl` client |
| `tests/smoke.py` | end-to-end smoke test |
| `tools/ops/` | audit backup, token rotation and client builds |
| `site/`, `docs/` | documentation sources and the generated GitHub Pages site |
| `compose.yml` | quickstart stack: rustyMind and its own Redis |

## Questions and bugs

Open an [issue on GitHub](https://github.com/handtrixx/rustyMind/issues). For a security problem use a private
security advisory instead (see the [security model](https://handtrixx.github.io/rustyMind/security.html)).

## License

MIT. See [`LICENSE`](LICENSE). Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).
