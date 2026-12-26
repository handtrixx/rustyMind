---
title: Rules, host notes and skills
nav: use
order: 68
description: Serve agent rules, per-host notes and skills from one git repository over MCP, with no files on the hosts and no sync. Content changes through the same door.
---
# Rules, host notes and skills

Agents need three kinds of standing instructions: **rules** that apply everywhere, a **note per host**
(what this machine is, what it can reach), and **skills** (short, tested procedures for a kind of task).
Usually they are files copied to every machine and kept in step by a timer. rustyMind serves them over
MCP instead: one repository is the store, rustyMind is the only door to it, and a host or an agent
needs nothing but its token.

- Nothing is synced. A change is visible to every agent within about half a minute.
- Nothing is cloned. Hosts hold no copy and no git credential for the repository.
- Each token sees what it may: the skills meant for it, and its own host's note by default. Any
  host's note is readable, and writing one is a convention, not an enforcement.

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
`rmctl users set <name> --host laptop`); that user's token gets that host's note by default. Any
caller may name another host (`host`) - the binding picks the default, it does not restrict reads.
With no host at all, only the shared rules come back, and the text says so. `host_note_get` returns
the note on its own. The rule "write only the note of your own host" is a convention: the tools say
it, the rules and skills carry it, the server does not enforce it.

### The stub

The one thing a client must hold locally is a file that tells the agent to ask. It names the host and
never changes, so nothing needs syncing. `rmctl stub --host laptop` prints it, and `--out AGENTS.md`
writes it (replacing only an earlier stub or a rendered rules file unless you add `--force`):

```markdown
# Agent rules

This host is **laptop**.

At the start of every session, before you do anything else, call the MCP tool whose name ends in `rules_get` with `{"host": "laptop"}` and follow what it returns: it holds this host's full rules.
Skills: the MCP tool whose name ends in `skill` lists the available skills in its description. When a request matches one, load it first (call it with the skill's name) and follow it.
If rustyMind cannot be reached, say so and continue with care.
```

The host is written into the stub because an agent often reaches rustyMind through a gateway that
forwards every client under one token; the token then cannot say which host it is. (The tool names
may carry a prefix there, which is why the stub says "ends in".) The wording was tested on two local
models with a full tool list: each started every session with `rules_get`, loaded the matching skill
for the tasks that needed one and none for the tasks that did not.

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
rmctl stub --host laptop          # the fixed AGENTS.md for a host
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

## Changing rules, notes and skills

Content changes through MCP too, never by editing a clone. The module `agent-config-write` has five
tools, each one a commit by the shared writer identity with a `Written-by: <user>` trailer. The text is
secret-scanned before it is committed (a finding refuses the write and names the line, not the text),
and the next read sees the change at once. Writes to the agent-config repository are serialized
across the complete operation, including skill permission and content reads. Agents should still
issue these writes sequentially and read back after each change.

| Tool | What it does | Who |
|---|---|---|
| `rules_set` | replaces `rules/agents.md` with a new complete text | admins |
| `host_note_set` | replaces `hosts/<host>.md` (creates it for a new host) | any token with the write module; by convention its own host's note |
| `skill_put` | creates or replaces a skill's `SKILL.md` from `name`, `description`, `body` (and for admins `audience`, `hosts`, `origin`) | see below |
| `skill_file_put` | creates or replaces one reference file of an existing skill (text, at most 200 KB, at most 40 files per skill) | as `skill_put` |
| `skill_archive` | marks a skill archived with a reason: it stays in git with its history, is neither listed nor loadable; `skill_put` brings it back | as `skill_put` |

**Who may write which skill.** A non-admin can create and change only skills that are theirs alone:
`audience` is forced to their own user name, so the skill appears in their own index and nobody else's.
A shared skill (no `audience`, or `*`), a skill for named other users, and any skill that belongs to
someone else can be written and archived only by an admin. That keeps an agent able to improve its own
procedures without being able to change what every other agent is told. A skill is an instruction every
reader follows, so publishing one is the admin's decision.

`skill_put` checks the input: the name is lowercase letters, digits, `-` and `_`; the description is 20
to 400 characters and must start with "Use when" (it is the trigger shown in the index, so it says when
the skill applies, not what it contains); the body is non-empty and at most 100 KB. Reference file paths
are relative, never contain `..` and are never `SKILL.md`.

The repository named by `AGENT_CONFIG_REPO` is deliberately **not** one of the knowledge-base write
repositories: `kb_new` and the other page tools cannot write into it. The tools appear only where a
writer token is configured, and a user needs the `agent-config-write` module (an empty `modules` list
means all enabled modules, so agents without a list get it; give a read-only user
`"modules": ["agent-config"]`). Each change is audited as `rules-set`, `host-note-set`, `skill-put`,
`skill-file-put` or `skill-archive` with the user and the name, never the text.

## Who may use it

Reading is the module `agent-config`; changing is `agent-config-write`. A user whose `modules` list
omits a module does not see its tools. Reading needs no write scope.
