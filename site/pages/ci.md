---
title: Use it from CI and scripts
nav: use
order: 50
description: Call every rustyMind feature from a pipeline or a shell script with the REST door, rmctl and rmvault.
---
# Use it from CI and scripts

Everything an agent can do over MCP can be done from a pipeline, a cron job or a shell script,
with no MCP client. There are three ways in; all of them use the same code on the server and
the same token, so the same permissions apply.

| You want | Use |
|---|---|
| to run any tool, or script against JSON | the REST door, `POST /v1/tools/<name>` |
| to run a tool by hand or in a shell script | `rmctl call <tool>` and the named `rmctl` commands |
| to deliver secrets to a deployment | `rmvault fetch`, `rmvault exec`, `rmvault render` |

## Give the pipeline its own user

Create one user per pipeline, with only the modules and scopes it needs, and rotate its
token like any other. A deployment job that only reads one namespace:

```bash
rmctl users set deploy-app --modules vault
rmctl vault grant app deploy-app
```

`users set` prints the new token once. Store it in your CI system's protected variables, not in the
repository. See [Users and tokens](users.html).

## The REST door

Every tool is a POST with a JSON object of its arguments. The response body is the tool's own
JSON.

```bash
curl -s -X POST https://kb.example.com/v1/tools/semantic_search \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"query": "how do we rotate the database password", "limit": 3}'
```

Discover what is available to the token first:

| Request | Answer |
|---|---|
| `GET /v1/me` | the user, scopes, modules and server version |
| `GET /v1/modules` | each module, whether it is enabled and whether you may use it |
| `GET /v1/tools?module=<name>` | the tools you may use, each with its JSON input schema |

Status codes:

| Code | Meaning |
|---|---|
| 200 | the tool ran and returned a result |
| 400 | bad arguments, or the tool refused the request (the body says why) |
| 401 | missing or unknown token |
| 403 | the module is off, not yours, not served on this host, or a scope or namespace forbids it |
| 404 | no such tool |

A refusal is always `{"error": "<reason>"}` with a non-200 status, so `curl --fail` and
`curl --fail-with-body` work as expected in a pipeline. The request body is limited to 2 MiB.

## rmctl in a script

`rmctl` talks MCP to the server (so it needs no REST support and shows exactly what an agent
would get). It reads `RUSTYMIND_URL` and `RUSTYMIND_TOKEN`. It exits non-zero when a tool returns an
error, so `set -e` stops the job.

```bash
export RUSTYMIND_URL=https://kb.example.com
# RUSTYMIND_TOKEN comes from the CI system's protected variables

rmctl search "release checklist" --json
rmctl call kb_grep --arg pattern="TODO" --arg max_matches=20
rmctl call vault_list --json '{"namespace": "app"}'
```

For a tool the named commands do not cover, `rmctl call <tool>` takes arguments as
`--arg key=value` (numbers and booleans are recognised), as `--json '{...}'`, or as JSON on
standard input. Tool names and parameters are in the [tool reference](reference-tools.html).

## Secrets for a deployment

`rmvault` is built for the moment a service starts. It is strict: if one namespace cannot
be read or one entry cannot be decrypted, it writes nothing and exits non-zero, so a deploy
never starts with half its secrets.

```bash
# as an environment file that Docker Compose reads back exactly (mode 0600)
rmvault fetch --ns app --env-out ./app.env
docker compose --env-file ./app.env up -d

# or without a file on disk
rmvault exec --ns app -- ./start-service.sh
```

`rmvault diff-env` compares an existing `.env` with the vault by key name, never by value, and
exits 3 when they differ. It is the check to run before and after you move a project to the
vault. `rmvault import` does the move: it creates one entry per `KEY=value` line, refuses
empty values, verifies each entry by fingerprint and supports `--dry-run`.

```bash
rmvault import --ns app --env-file ./.env --dry-run
rmvault import --ns app --env-file ./.env
rmvault diff-env --ns app --env-file ./.env
```

## Example: a GitHub Actions job

Store the token as a repository secret and pass it through the environment. Do not echo it,
and do not put it in the command line.

```yaml
name: deploy
on: workflow_dispatch
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      RUSTYMIND_URL: https://kb.example.com
      RUSTYMIND_TOKEN: ${{ secrets.RUSTYMIND_DEPLOY_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - name: Install the client
        run: |
          curl -fsSL -o rmvault https://example.com/downloads/rmvault-x86_64-linux
          chmod +x rmvault
      - name: Fetch secrets
        run: ./rmvault fetch --ns app --env-out ./app.env
      - name: Deploy
        run: docker compose --env-file ./app.env up -d
      - name: Remove the environment file
        if: always()
        run: rm -f ./app.env
```

Build the client binaries with `tools/ops/build-clients.sh` and host them where your runners
can fetch them; the script writes static Linux and macOS builds with a `SHA256SUMS` file to
`dist/`. Verify the checksum in the job.

## Files for a host

`rmctl sync <bundle> --to <directory>` writes a [file bundle](dist.html) (skills, rules, configuration
templates) to a host and verifies every file. It is the call for a cron job, a systemd timer or a
deployment step, and it exits non-zero when anything fails.

## Keep secrets out of logs

- Values go to the vault on standard input (`rmvault put`, `rmctl vault put`), never on the
  command line, which shows up in process lists and shell history.
- `rmvault fp <ns> <key>` prints a 12-character fingerprint, which proves two copies are
  equal without printing either.
- A CI system masks only the values it knows. Do not print `RUSTYMIND_TOKEN`, an env file or a
  `rmvault get` result.
- A runner that can be reached by untrusted code (pull requests from forks) should not receive
  the token at all.
