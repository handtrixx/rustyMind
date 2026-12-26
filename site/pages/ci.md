---
title: Use it from CI and scripts
nav: use
order: 50
description: Call rustyMind features from a pipeline or shell script with the REST door and rmctl.
---
# Use it from CI and scripts

Everything an agent can do over MCP can be done from a pipeline, a cron job or a shell script,
with no MCP client. The REST door and `rmctl` use the same server-side code and permissions.

| Need | Interface |
|---|---|
| Run any visible tool with JSON | the REST door, `POST /v1/tools/<name>` |
| Run a tool by hand or in a shell script | `rmctl call <tool>` and the named `rmctl` commands |
| Search or administer from a script | `rmctl search`, `rmctl users`, `rmctl audit`, `rmctl config` |

## Give the pipeline its own user

Create a scoped user rather than sharing an admin token:

```bash
rmctl users set deploy-app --modules kb-read --collections acme/kb-main
```

The new token is printed **once**, on standard output only. Store it in your CI credential manager;
never paste it into a repository, log or command line.

## Search and call tools

```bash
export RUSTYMIND_URL=https://kb.example.com
export RUSTYMIND_TOKEN=<pipeline token>

rmctl status
rmctl search "release checklist" --json
rmctl call kb_grep --arg pattern="TODO" --arg max_matches=20
rmctl call kb_scan --arg text="ordinary release notes"
```

The equivalent REST calls are:

```bash
curl -sS -X POST "$RUSTYMIND_URL/v1/tools/kb_grep" \
  -H "Authorization: Bearer $RUSTYMIND_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"pattern":"TODO","max_matches":20}'
```

## Administration from a pipeline

`rmctl` also covers user management, audit and runtime settings:

```bash
rmctl users
rmctl users rotate deploy-app
rmctl audit --action user-rotate
rmctl config list
```

Use a separate admin or operator identity for these commands. Do not give a pipeline the admin
module merely because it needs to read the knowledge base.

## Keep tokens out of logs

- Never print `RUSTYMIND_TOKEN`, `users.json` or a token returned by `rmctl users set` or
  `rmctl users rotate`.
- A CI system masks only the values it knows. Treat command output as potentially sensitive.
- A runner that can be reached by untrusted code (for example pull requests from forks) should
  not receive the token at all.
- Use narrow modules and collection/write scopes so a leaked token reaches only what it needs.
