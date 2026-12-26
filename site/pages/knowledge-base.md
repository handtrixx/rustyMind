---
title: Knowledge base
nav: use
order: 30
description: How rustyMind indexes, searches and writes a Markdown knowledge base with Git or encrypted in-memory storage.
---
# Knowledge base

## Page format

A page is a Markdown file under the configured prefix. rustyMind reads an optional header of
bullet fields right after the title, and uses them for filtering and ranking:

```markdown
---
title: Rotate the database password
tags:
  - runbook
---
* **kb-id:** `rotate-db-password`
* **importance:** high
* **tags:** runbook, database
* **updated:** 2025-01-15T10:00:00+00:00
* **summary:** Steps to rotate the primary database password without downtime.

## Procedure
...
```

| Field | Meaning |
|---|---|
| `kb-id` | Stable identifier of the page. |
| `importance` | `low`, `medium`, `high` or `critical`; used to order listings. |
| `tags` | Free tags for filtering. |
| `summary` | One line shown in listings. |
| `superseded-by` | Points at the page that replaced this one. |
| `origin` | Who or what produced the page, for example `user` or `agent-run`. |

A page is **archived** when its title starts with `ARCHIVE:`, it carries the `archive` tag, or
it has `superseded-by`. Archived pages stay in git but are hidden from search and listings
unless a client asks for them.

## Searching

`semantic_search` embeds the query and combines the nearest chunks with a BM25 keyword match
by reciprocal rank fusion (`TEXT_WEIGHT` sets the keyword share). It returns the best chunk
per page, with a snippet and which signals matched. `list_memories` lists pages by
importance, `kb_read_page` reads a page or one section, and `kb_browse` lists paths. `kb_grep` matches a
regular expression line by line, for the exact string that a meaning search ranks too low.
All of them are restricted to the caller's read scope.

From a shell: `rmctl search`, `rmctl grep`, `rmctl read`, `rmctl browse`. In the browser: the
Knowledge base page of the [web GUI](gui.html). These tools belong to the `kb-read` module and
the write tools below to `kb-write` (see [Modules](modules.html)), so an agent can be given
search without write.

## Writing

Writes go through one endpoint so that they can be checked and audited:

- In the default Git backend, `kb_new`, `kb_update` and `kb_archive` write through the git host's contents API. The
  page is rendered in a fixed shape, committed with a conventional message
  (`kb: add <id>`, `kb: update <id>`, `kb: archive <id>`), and attributed in the audit log. The git
  author is the shared writer account, so each commit also ends with a trailer
  `Written-by: <user>` naming the rustyMind user who made the change; `git log` alone answers who wrote a page.
- Content is scanned for secret-shaped values before the commit. A finding blocks the write
  and reports line numbers and reasons, never the line itself. `kb_scan` runs the same check
  on arbitrary text.
- Nothing is ever deleted: archiving marks a page, it does not remove it.

In the Git backend, writes are **off** unless `WRITE_GITEA_TOKEN` and `WRITE_REPOS` (or its
single-repo alias `WRITE_REPO`) are both set. A user can write only to repositories that are both
in the server's `WRITE_REPOS` and in their own `write_repos`. When a user can write to exactly one
repository the write tools need no more; when several are possible the tools take `repo`
(`rmctl new --repo R`), and without it the error lists the choices. Use a dedicated git identity
with write access to those repositories only.

## Storage backends

`KB_STORAGE_BACKEND=git` selects the existing Gitea adapter. `KB_STORAGE_BACKEND=memory` selects
the in-memory KB store. In memory mode, `GIT_REPOS` supplies logical collection names rather than
a required Gitea connection. `KB_MEMORY_PATH` names the encrypted snapshot and `KB_ENCRYPTION_KEY`
supplies its secret through the compose environment. Every accepted write is persisted to the
encrypted snapshot before success is returned; startup fails closed on a missing key, wrong key,
or damaged snapshot. Back up both the snapshot and its key.

The admin-only `kb_mirror` tool can optionally export the in-memory KB as plaintext Markdown into
a dedicated Git worktree under `KB_MIRROR_DIR`. `KB_MIRROR_REMOTE` is optional for a local export
and can be set to push the worktree. These exports are formatted for Obsidian-compatible tools and
are **not encrypted**; they are a separate export path, not a substitute for the encrypted snapshot
or its backup.

For an explicit migration from existing Gitea content, call the same admin-only tool with
`operation: "import"` (optionally with `repo` and `replace`). It reads full Markdown through the
Gitea adapter and imports all pages in one encrypted transaction. Identical pages are skipped; a
conflict fails without changes unless `replace: true` is explicitly set. No import runs at startup,
and `dry_run` is rejected for import. Production cutover and backup verification are separate
operator steps.

## Staleness report

`kb_cleanup_report` lists pages whose `updated:` stamp is older than `CLEANUP_STALE_DAYS`
(default 90) and archive candidates older than `CLEANUP_ARCHIVE_DAYS` (default 180). It only
reports; it changes nothing.

## Keeping an off-site copy

An optional git mirror (`KB_MIRROR_*`) pushes the knowledge-base repositories to a dedicated
remote with `git push --mirror`. The remote must be a repository used only for this, because
every ref there is overwritten.
