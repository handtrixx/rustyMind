---
title: Rules, host notes and skills
nav: use
order: 68
description: Serve agent rules, per-host notes and skills from one git repository over MCP, with no files on the hosts and no sync.
---
# Rules, host notes and skills

Agents need three kinds of standing instructions: **rules** that apply everywhere, a **note per host**
(what this machine is, what it can reach), and **skills** (short, tested procedures for a kind of task).
Usually they are files copied to every machine and kept in step by a timer. rustyMind serves them over
MCP instead: one repository is the store, rustyMind is the only door to it, and a host or an agent
needs nothing but its token.

- Nothing is synced. A change is visible to every agent within about half a minute.
- Nothing is cloned. Hosts hold no copy and no git credential for the repository.
- Each token sees only what it may: its own host's note, the skills meant for it.

This is the `agent-config` [module](modules.html). It is served only where `AGENT_CONFIG_REPO` is set.

## The repository

```
rules/agents.md            the shared rules
hosts/<host>.md            one note per host
skills/<name>/SKILL.md     one directory per skill, with any reference files beside it
```

`AGENT_CONFIG_REPO=owner/repo` (a [setting](settings.html), changeable at run time) names it, and the
service's git token must be able to read it. The repository is read through the same archive call as
the knowledge-base repositories, parsed once and reused for 30 seconds. If it cannot be reached, the
last good copy is served and the answer says so.

## Rules and host notes

`rules/agents.md` holds the shared rules. `hosts/<host>.md` holds the note for one host and may start
with `skip-sections: Heading one; Heading two` in its frontmatter to leave shared sections out for that
host.

The tool `rules_get` returns the shared rules followed by the caller's host note as one text:

```
# AGENTS.md - Agent instructions for the /data workspace

This server is <host>.


<the shared rules, minus the skipped sections>

## Host-specific notes (<host>)

<the host note>
```

Which host? A user in the [registry](users.html) can be **bound to a host** (`"host": "laptop"`, or
`rmctl users set <name> --host laptop`); that user's token gets that host's note. A token bound to a
host cannot ask for another host's; an admin can; a token with no binding may name one (`host`). With
no host at all, only the shared rules come back, and the text says so. `host_note_get` returns the note
on its own.

### The stub

The one thing a client must hold locally is a file that tells the agent to ask. It never changes, so
nothing needs syncing:

```markdown
# Agent rules

At the start of every session call the MCP tool `rules_get` and follow what it returns.
If rustyMind cannot be reached, say so and continue with care.
```

## Skills

A skill is a directory with a `SKILL.md`:

```markdown
---
name: backup-health
description: Use when asked whether the backups are healthy, or before restore work.
audience: [alice-agent]
hosts: [server1]
---
# Backup health
...the procedure, with the commands, in plain markdown...
```

| Frontmatter | Meaning |
|---|---|
| `name` | must equal the directory name (letters, digits, `-`, `_`) |
| `description` | required, one or two sentences that start with "Use when": this is the trigger |
| `audience` | optional: user names that may use the skill; empty or `*` means everyone; an admin sees all |
| `hosts` | optional: only listed for tokens bound to one of these hosts (other tokens can still load it by name) |
| `origin` | optional note, for example `external` for an imported third-party skill |

A skill that is broken (no `SKILL.md`, no description, a name that differs from its directory) is left
out and logged, never half-served.

### How an agent finds and loads a skill

The tool `skill` has **the list of the caller's skills in its description**, generated for each caller
every time tools are listed. A model therefore sees every skill's name and trigger at the start of a
session, in any MCP client, with no local skills folder. This is the same idea as a local skill list:
only names and triggers are always in context, and the procedure itself costs context only when used.

- `skill` with a `name` returns that skill's instructions (without the frontmatter) and lists its
  reference files.
- `skill` with no name lists the skills again.
- `skill_file` returns one reference file as text, in pages when it is long (`offset`, `limit`).
  Scripts come back as text; the agent writes them to a temporary file to run them. Files that are not
  text cannot be shown.

A skill outside the caller's audience is neither listed nor loadable, and the error does not reveal
that it exists. Descriptions are clipped to 300 characters in the list, and the list names at most 60
skills (the rest are available through `skill` with no name).

## From a shell

```bash
rmctl rules --host laptop         # the rendered rules of a host (default: the host of your token)
rmctl host-note                   # the note of your host on its own
rmctl skills                      # the skills you may use
rmctl skill backup-health         # one skill
rmctl skill backup-health --file references/api.md --offset 60000   # a reference file, second page
```

The same tools are REST calls (`POST /v1/tools/rules_get` and so on, see the
[tool reference](reference-tools.html)) and are listed on the Tools page of the [GUI](gui.html).
Every load is written to the [audit log](security.html) as `rules-get`, `skill-get` or `skill-file`
with the user and the name, never the text.

## Who may use it

The module is `agent-config`; a user whose `modules` list omits it does not see the tools. Reading
needs no write scope, and nothing in this module changes the repository. Editing the files in git is
how the content changes today.
