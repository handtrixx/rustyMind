---
title: Connect a client
nav: use
order: 10
description: Connect Claude Code, Zed or any MCP client to rustyMind with a bearer token.
---
# Connect a client

rustyMind speaks MCP over streamable HTTP. Any client that supports a remote MCP server with
a custom `Authorization` header can use it. This page gives the settings for the common ones
and for a client you write yourself.

You need three values:

- **URL**: `https://kb.example.com/mcp` for all modules, or `https://kb.example.com/mcp/kb-read`
  for one module (see [Modules](modules.html)).
- **Token**: the user's token from the [user registry](users.html). Give each client its own.
- The **Host** of the URL must be listed in `ALLOWED_HOSTS` on the server.

rustyMind has no OAuth flow. Always send the token in the `Authorization: Bearer <token>`
header; a client that tries OAuth against it will fail.

## Check the connection first

Before you configure an agent, prove the token and the URL work:

```bash
curl -s -H "Authorization: Bearer <token>" https://kb.example.com/v1/me
```

The answer names the user, their scopes and the modules they may use. `401` means the token is
wrong or unknown, `403` means the host is not allowed. The same check from the shell client:

```bash
export RUSTYMIND_URL=https://kb.example.com
export RUSTYMIND_TOKEN=<token>
rmctl me
rmctl tools
```

## Claude Code

Add the server with the command line:

```bash
claude mcp add --transport http rustymind https://kb.example.com/mcp \
  --header "Authorization: Bearer <token>"
```

Or put it in a `.mcp.json` file in the project. The `type` field is required for a remote
server:

```json
{
  "mcpServers": {
    "rustymind": {
      "type": "http",
      "url": "https://kb.example.com/mcp",
      "headers": {"Authorization": "Bearer ${RUSTYMIND_KEY}"}
    }
  }
}
```

`${VAR}` is expanded from the environment, so the token stays out of the file you commit.
Choose a variable name that does not look like a credential: Claude Code can treat variables
named like `..._TOKEN` or `..._KEY` as secrets and not pass them into a remote server's
headers, which sends an empty token and fails with 401. If that happens, use a neutral name,
set the header literally in your user-level configuration, or use a `headersHelper` command.

To give one agent only the knowledge base, use the narrow endpoint:

```bash
claude mcp add --transport http rustymind-kb https://kb.example.com/mcp/kb-read \
  --header "Authorization: Bearer <read-only-token>"
```

## Zed

Add a context server to Zed's `settings.json`. A remote server without an `Authorization`
header makes Zed start an OAuth flow, so always set the header:

```json
{
  "context_servers": {
    "rustymind": {
      "url": "https://kb.example.com/mcp",
      "headers": {"Authorization": "Bearer <token>"}
    }
  }
}
```

The settings file is plain text. If it is shared or synced, use a token that can only
read the knowledge base (`modules: ["kb-read"]`).

## Codex

Codex reads MCP servers from `~/.codex/config.toml` (or a trusted project's `.codex/config.toml`).
`bearer_token_env_var` names an environment variable whose value Codex sends as the bearer token:

```toml
[mcp_servers.rustymind]
url = "https://kb.example.com/mcp"
bearer_token_env_var = "RUSTYMIND_KEY"
```

Set `RUSTYMIND_KEY` in the environment that starts Codex. Codex's own `enabled_tools` and
`disabled_tools` options can narrow the tool list further on the client side; the server-side
modules remain the limit that cannot be bypassed.

## Any other MCP client

Look for "remote", "HTTP" or "streamable HTTP" server support with custom headers, and give it
the URL and the header above. If a client can only start local programs (stdio), run a bridge
that forwards to the URL with the header, or skip MCP and use the [REST door](ci.html) or
`rmctl`, which need no MCP support at all.

A hosted client that can only add a server through an OAuth sign-in (some chat products' web
connectors) cannot connect, because rustyMind authenticates with a bearer token only. Use a
local client, or `rmctl` and the REST door, instead.

If you write a client, send JSON-RPC `initialize`, `tools/list` and `tools/call` to the URL
with `Content-Type: application/json` and `Accept: application/json, text/event-stream`. The
result of a tool call is a text content item holding a JSON document.

## What the agent sees

`tools/list` returns only the tools the token's user may use on that endpoint. A user limited
to `kb-read` sees the read tools and nothing else; the server also refuses a call to a tool it
does not list. The agent gets an error object, `{"error": "..."}`, rather than a protocol
failure, so it can read the reason.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| 401 on every call | wrong token, or the client did not send the header (check variable expansion) |
| 403 with a host message | the URL's host is not in `ALLOWED_HOSTS`, or the module is limited by `VAULT_HOSTS` or `ADMIN_HOSTS` |
| a tool is missing from the list | the module is off in `MODULES`, not in the user's `modules`, or not served on this endpoint |
| client asks to log in with a browser | it found no `Authorization` header and fell back to OAuth |
| `no access to namespace` | the user has no grant on that vault namespace |
