---
title: Sync files to hosts
nav: use
order: 55
description: Serve skills, rules and configuration templates from git to your hosts with the dist module and rmctl sync.
---
# Sync files to hosts

Agents and servers need more than knowledge and secrets: they need **files** in place. An agent's
skills are directories with a script and an image, a rules file has to exist as a file for the editor
to read it, a configuration template belongs in a known folder. The `dist` module serves such files
from git and `rmctl sync` puts them on a host.

Git stays the store and the source of truth. rustyMind reads the repository's archive and serves it;
it keeps no copy of its own. A change you push is visible to hosts within about a minute.

This module is for **small, text-like bundles** and the occasional image. Large files and binaries
are not its job; use a tool made for that, and see [what is not served](#what-is-not-served).

## Define a bundle

A bundle is a path in a repository. Set `DIST_BUNDLES` to a comma-separated list of
`name=owner/repo:path`; leave out `:path` to serve the whole repository.

```bash
DIST_BUNDLES=skills=acme/agent-config:skills,rules=acme/agent-config:agents.md,hosts=acme/agent-config:hosts
```

The path can be a directory or a single file. The name is 1-64 characters of `a-z`, `0-9`, `.`, `_`
and `-`. A malformed list stops the service at start with a message, so a typo cannot silently drop a
bundle. The token in `GITEA_TOKEN` must be able to read each repository.

Two limits apply, both in bytes: `DIST_MAX_FILE_BYTES` (default 2 MiB) for one file and
`DIST_MAX_BUNDLE_BYTES` (default 20 MiB) for a whole bundle.

## Grant a bundle

The `dist` module is on for everyone by default, like the other modules. To narrow it, list the
bundles in the user's registry entry; an empty or missing list means every configured bundle.

```bash
rmctl users set host-a --modules dist --bundles skills,rules
```

A host that only keeps skills in step needs nothing else: no knowledge-base scope, no vault.

## Sync a bundle

```bash
export RUSTYMIND_URL=https://kb.example.com
export RUSTYMIND_TOKEN=<token>

rmctl sync skills --to /srv/agents/skills --dry-run   # show what would change
rmctl sync skills --to /srv/agents/skills             # write it
rmctl sync skills --to /srv/agents/skills --delete    # also remove files deleted in git
```

What `rmctl sync` does, in order:

1. Fetches the manifest and checks it. A path that is absolute, empty or contains `..`, a mode other
   than `0644` or `0755`, or a malformed hash stops the run before anything is written.
2. Compares each file with the local copy by content and mode, and fetches only what differs.
3. Verifies the sha256 of every file against the manifest, writes it through a temporary file in the
   same directory and renames it into place. A reader never sees a half-written file, and a file that
   fails verification is not written.
4. Sets the file mode from the manifest: `0755` for files that are executable in git, `0644` for the
   rest.
5. Records what it wrote in `.rmsync-<bundle>.json` in the target directory. Only files listed there
   are ever deleted, and only with `--delete`. Files you added yourself are left alone.

It refuses to write through a symbolic link or into a path that exists as something other than a
regular file, and it exits non-zero on any failure, so `set -e` and your scheduler notice.

A local edit to a synced file is overwritten at the next sync. Edit the file in git instead.

### Keep a host in step

Run the sync from your scheduler. A systemd timer, a cron line or a macOS LaunchAgent that calls the
command above every few minutes is enough. If rustyMind cannot be reached the command fails and the
files already on disk stay as they are, so a host keeps working with its last good copy.

## Look without syncing

```bash
rmctl bundles            # the bundles you may sync, with file count, size and revision
rmctl bundles skills     # the manifest: every file with size, mode and sha256
```

The **revision** is a short hash of the manifest. Two hosts with the same revision hold the same
files. The [web GUI](gui.html) shows the same on its Files page.

## The tools

The module has three tools, listed in the [tool reference](reference-tools.html): `dist_list`,
`dist_manifest` and `dist_get`. Over REST:

```bash
curl -s -X POST https://kb.example.com/v1/tools/dist_manifest \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"bundle": "skills"}'
```

`dist_get` returns one file as `utf8` text or as `base64` for anything else, with the sha256 of the
raw bytes so that a client can verify it before it writes.

## What is not served

- **Symbolic links and special files.** They are listed under `skipped` in the manifest with the
  reason, and never written to a host.
- **Files above `DIST_MAX_FILE_BYTES`.** They are skipped, not truncated.
- **Bundles above `DIST_MAX_BUNDLE_BYTES`.** That is an error; split the bundle.
- **Binaries and large files.** Compiled programs, archives, disk images and media belong to tools
  built for them (a release registry, a file-sync client, backups). `dist` has no cache of its own and
  reads the whole repository archive for each bundle, which suits configuration, not artifacts.
- **Secrets.** Do not commit them into a bundle. Use the [vault](vault.html); a configuration template
  can contain `{{vault:NS/KEY}}` placeholders that `rmvault render` fills on the host.
