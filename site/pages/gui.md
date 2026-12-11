---
title: Web GUI
nav: use
order: 60
description: Use the rustyMind web interface to search the knowledge base, manage secrets and users, and run any tool.
---
# Web GUI

rustyMind serves a web interface at `/ui`, for the things you would otherwise do with `rmctl`
or an MCP client. It needs no extra service and no build step: the files are part of the
binary. The GUI does nothing the server's other doors do not already allow. Every action is a
call to the REST door with your token, so scopes, modules and host rules apply exactly as
they do elsewhere.

Open `https://kb.example.com/ui` (or `http://127.0.0.1:8000/ui/` on the host itself).

## Sign in

There are two ways in. When the server has [OpenID Connect sign-in](oidc.html) configured, the page
offers **Sign in with your identity provider**; you authenticate there (with whatever it requires,
such as a second factor) and come back signed in as the registry user your identity is mapped to.
The session is a cookie that the page cannot read, and it ends after the configured lifetime or
idle time. Showing a secret, rotating a token or managing users after a while sends you to the
provider again.

The other way is to paste a token from the [user registry](users.html). The token is kept in the
browser tab only (session storage, gone when the tab closes) and is sent as an `Authorization`
header with each call. Sign out clears it. A wrong token shows the reason and does not clear what
you typed.

The pages that appear depend on you. The sidebar lists only the sections your user may use, and
a section whose module is off on the server is not shown at all.

## Pages

| Page | Module | What you can do |
|---|---|---|
| Dashboard | any | see index counters, the last sync, which modules are available to you, and which clients called recently |
| Knowledge base | `kb-read` | search by meaning or by exact pattern, open a page; with `kb-write` also create, edit and archive pages |
| Vault | `vault` | list namespaces and entries, show or copy a value, add or change an entry, see the version history and restore one, delete, grant or revoke a user's access to a namespace |
| Files | `dist` | see the file bundles you may sync, with revision, size and the manifest of each file |
| Rules | `agent-config` | the rules an agent receives for a host (rendered, with its size against the 12k advice); admins also edit the shared rules and the host notes, and preview the render per host |
| Skills | `agent-config` | the skills you may use with their trigger and audience; show one with its files; with `agent-config-write` create, edit, add reference files and archive (a non-admin's skills are private to them; admins set the audience) |
| Users | `admin` | create a user, change scopes and modules, bind a user to a host, mark operators, rotate a token, delete a user; elevate an operator for a limited time and end an elevation (see [Administering rustyMind](admin.html)) |
| Audit | `admin` | read the audit log, filtered by user or action |
| Settings | `admin` | change the run-time settings (checked, saved in the settings file, applied at once; the ones that decide who gets in are marked session only); read the rest of the configuration, where secrets show only whether they are set |
| Tools | any | run any tool you may use from a form generated from its input schema |

**Tokens are shown once.** When you create a user or rotate a token, the new token appears in a
box with a Copy button and is not retrievable afterwards. If you lose it, rotate again.

**The Tools page is the completeness guarantee.** It lists every tool your token may call,
with the description and parameters the server reports, so a feature never exists only on the
command line. It also offers "Copy as curl", which gives the equivalent REST request.

## Security properties

- The assets are served without authentication, and contain no data; everything shown comes from
  authenticated calls.
- A strict Content-Security-Policy allows only the service's own scripts and styles, forbids
  framing and external connections, and the code builds the page without inserting markup from
  data, so a value cannot inject script.
- A pasted token never goes into a URL, a cookie or local storage. An OpenID Connect session lives in a
  signed HttpOnly cookie that scripts cannot read.
- A vault value is displayed only after you press Show, and is wiped when the box closes, which it does by itself after 30 seconds.
- Put the GUI on the same hosts as the rest of the service. To keep the vault and the user
  management off a public route, set `VAULT_HOSTS` and `ADMIN_HOSTS`; the GUI's calls are
  refused there like any other.

Set `UI_ENABLED=false` to remove the GUI entirely; `/ui` then returns 404 and nothing else
changes.

## What the GUI does not do

- It does not change the server's environment. The run-time settings can be edited on the Settings page
  (see [Change settings at run time](settings.html)); everything else, such as ports, URLs and secrets,
  stays in the environment.
- It cannot manage users when the registry file is mounted read-only. The Users page then says
  so; see [Users and tokens](users.html).
