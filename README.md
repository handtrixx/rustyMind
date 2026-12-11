# rustyMind

One memory and one vault for the agents and servers you run.

rustyMind is a self-hosted service, written in Rust, that does two jobs behind one
authentication layer:

- **Knowledge base.** Markdown pages in a git repository are indexed into Redis and searched
  by meaning and by keyword together. Agents read them over MCP, each user sees only the
  repositories they were granted, and writes go through one audited endpoint that refuses
  secret-shaped content.
- **Vault.** Secrets are stored per namespace, encrypted with ChaCha20-Poly1305, versioned
  (restore any of the last ten versions), delivered to deployments as an environment file,
  files, or a process environment, and rotated without locking anyone out.

It is **modular** and reachable four ways, all running the same code with the same token and
limits:

- **MCP** for agents: one endpoint for everything, or one per module (`/mcp/kb-read`, ...), so an
  agent gets only the features it needs. Modules: `kb-read`, `kb-write`, `vault`, `dist`, `mirror`, `admin`.
  Switch them off per instance (`MODULES`) or per user.
- **REST and CLI** for pipelines and servers: `POST /v1/tools/<name>` runs any tool, `rmctl` runs
  any tool or administers users, `rmvault` delivers secrets.
- **File distribution**: `dist` serves small git-backed bundles (skills, rules, config templates) with
  hashes and file modes; `rmctl sync` writes them to a host, verified and atomic.
- **Sign-in for people** with OpenID Connect (any provider), session cookies with CSRF protection,
  step-up before secrets are shown, and a throttle on failed logins.
- **Settings you change while it runs**: a settings file edited by `rmctl config` or the GUI, validated
  and applied live, instead of environment variables.
- **Web GUI** at `/ui`: search and edit pages, manage secrets and versions, users, audit log,
  settings, and a form for every tool.

Documentation: **https://handtrixx.github.io/rustyMind/**

## Quickstart

```bash
git clone https://github.com/handtrixx/rustyMind.git && cd rustyMind
cp .env.example .env && chmod 600 .env     # set GITEA_URL, GITEA_TOKEN, GIT_REPOS, EMBED_URL
python3 - <<'PY'
import json, secrets
json.dump({"users": [{"name": "admin", "token": secrets.token_hex(32), "admin": True}]}, open("users.json", "w"))
PY
chmod 600 users.json && mkdir -p data          # PUID/PGID/TZ in .env if you are not uid 1000 (see Operations)
docker compose up -d --build
curl -s http://127.0.0.1:8000/healthz        # ok
```

The [quickstart](https://handtrixx.github.io/rustyMind/quickstart.html) continues from here:
store a first secret, search a first page, deliver secrets to a deployment. Then open
`http://127.0.0.1:8000/ui/` and sign in with the admin token, or see
[connect a client](https://handtrixx.github.io/rustyMind/clients.html) for Claude Code and Zed and
[use it from CI](https://handtrixx.github.io/rustyMind/ci.html) for pipelines.

## Security in one paragraph

Values are encrypted at rest with per-namespace keys that are wrapped for each user from that
user's API token. **The service holds every token in its registry, so it can decrypt
everything it serves**: protect `users.json` like the master secret, and read the
[security model](https://handtrixx.github.io/rustyMind/security.html) before storing real
secrets.

## Development

```bash
./run lint         # cargo fmt --check + clippy, warnings are errors
./run test         # unit tests
python3 tests/smoke.py   # end-to-end smoke test in Docker (modules, REST, GUI assets, CLI, vault, rotation)
./run site         # regenerate docs/ from site/ and the code
./run site-check   # enforce the site rules (site/RULES.md)
```

The documentation under `docs/` is generated: reference pages come from the code, and CI
fails when they drift. The rules for the site and the logic that enforces them live together
in [`site/RULES.md`](site/RULES.md) and [`tools/site_check.py`](tools/site_check.py).

## Layout

| Path | What |
|---|---|
| `src/` | the service (`rustymind`, with `src/ui/` for the web GUI) and the clients `rmvault` and `rmctl` |
| `tests/smoke.py` | end-to-end smoke test |
| `tools/ops/` | backup, restore drill, token rotation, client builds |
| `site/`, `docs/` | documentation sources and the generated GitHub Pages site |
| `compose.yml` | quickstart stack: rustyMind and its own Redis |

## Questions and bugs

Open an [issue on GitHub](https://github.com/handtrixx/rustyMind/issues). For a security problem use a private
security advisory instead (see the [security model](https://handtrixx.github.io/rustyMind/security.html)).

## License

MIT. See [`LICENSE`](LICENSE). Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).
