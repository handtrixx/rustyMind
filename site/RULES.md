# rustyMind site rules

These rules govern everything published from this repository: the README, the files
under `site/`, the generated `docs/`, and the source tree itself (the repository is public
and mirrored). They exist in two forms that must stay in step:

- this file, for humans and agents writing content;
- `tools/site_check.py`, which enforces the mechanical ones. `./run site-check` (part of
  `./run ci`) fails when a rule is broken or when generated pages drift from the code.

If you change a rule here, change the checker in the same commit, and the other way
round. The checker prints the rule id (R1, C2, D3, ...) of every violation; the ids below
are the ones it uses. A rule without a matching check is a bug in one of the two files.

## Audience and purpose

The site has one job: let someone who has never heard of rustyMind decide in a few
minutes whether it fits, and then get it running without asking us. Two readers:

- **The evaluator** (landing page): is this for me? What does it do, what does it not
  do, how is it secured?
- **The operator** (docs): install, configure, run, upgrade, back up, recover.

Write for them. Do not write the project's history, internal decisions or hosting.

## Public safety (R, enforced on every tracked file)

The repository is public, and a mirror publishes all of it, so the checker scans every
tracked file, not just `docs/`. The rules work by **allow-list**, so the public tree never
has to name what it protects:

- **R1 Hostnames.** Every host name in a URL or domain-like token must be on the
  allow-list in `tools/site_check.py` (`example.com` and its subdomains, `localhost`,
  `github.com`, and the other public services the docs link to). Examples use
  `example.com`, `kb.example.com`, `acme/kb-main`. An unknown domain fails, whoever owns it.
- **R2 Private addresses.** No private, CGNAT/overlay-network or link-local IP addresses.
  The documentation placeholders `10.0.0.x` and `192.0.2.x` and loopback are allowed.
- **R3 Host paths.** No absolute paths into a home directory or a specific machine's
  layout. Only the in-container paths the software itself uses (`/data`, `/run`, `/app`)
  and generic system paths are allowed.
- **R4 No tracker or planning references.** No ticket ids, work-package or decision
  labels, "decided on <date>" narrative, or references to a private issue tracker.
  The top-level `roadmap.md` is the sole exception for product roadmap planning.
  Releases are described in `CHANGELOG.md` by version.
- **R5 Maintainer-specific names.** Names of the maintainer's own machines, internal tools,
  projects and people cannot be recognised by structure, so they are kept in a private
  deny-list, **not** in this repository. The checker reads it from the file named by the
  `SITE_DENYLIST` environment variable, or from a private sibling checkout of the operations
  repository when one exists next to this one. A `SITE_DENYLIST` that points at a missing file is an
  error, never a silent skip. `--require-denylist` (used by the pre-push hook) fails when
  no deny-list is found, so the check cannot be skipped by accident.
- **R6 Personal data.** E-mail addresses must be on the allow-list (`@example.com`,
  `@users.noreply.github.com`). The same applies to the author and committer of every commit,
  because the history is published too; the maintainer's public address is allowed through
  `SITE_AUTHOR_ALLOW`, and automation identities are never public authors. The copyright holder
  in `LICENSE` is the one place a personal name may appear.
- **R7 No secrets.** No credential-shaped value, private key block or assignment of a
  literal secret. Examples use obvious placeholders (`changeme`, `<token>`, `${VAR}`).
  The scanner's own test fixtures are the single exception and are listed in the checker.
- **R8 No operator runbooks of ours.** Files named like a specific deployment (production
  or staging compose files, cutover and rollback scripts, token maps, a runbook with
  real hosts) do not belong in this repository. Docs describe how *anyone* operates
  rustyMind, with generic examples.

## Content (C)

- **C1 Docs cannot drift from the code.** Reference pages are generated: the MCP tool and
  module list from `src/mcp.rs`, `src/admin.rs`, `src/dist.rs`, `src/agentcfg.rs`, `src/agentcfg_write.rs` and `src/modules.rs`, the CLI usage from `src/bin/rmvault.rs` and `src/bin/rmctl.rs`, the
  configuration table from `.env.example`. `./run site` regenerates `docs/`; the checker
  fails when the committed `docs/` differs from a fresh build.
- **C2 Everything is documented.** Every MCP tool, every `rmvault` and `rmctl` command and
  every environment variable read in `src/config.rs` and every run-time setting (the `KEYS` table in
  `src/settings.rs`) appears in the reference pages.
- **C3 One version.** The version on the site, in `CHANGELOG.md` and in `Cargo.toml` is
  the same, and the changelog has an entry for it.
- **C4 Claims are checkable.** Statements about security or behaviour say what the
  guarantee is and what it is not. The trust caveat of token-derived vault keys is stated
  on the security page. No unmeasured numbers, no superlatives.
- **C5 Commands are runnable.** Shell blocks use placeholders in `<angle brackets>` or
  `example.com` hosts, never real credentials, never a path that exists only on one
  machine.
- **C6 Links resolve.** Every internal link and fragment points at an existing page and
  anchor. External links go only to allow-listed hosts.
- **C8 Every consumer path is documented.** A feature must be usable by someone who reads only
  the docs, whichever door they use. The checker derives the list from the code: every module in
  the `MODULES` table and its `/mcp/<module>` endpoint appear on the modules page and in the
  tool reference; every REST route in `src/main.rs` is named somewhere on the site; every page of
  the web interface (the `PAGES` table in `src/ui/app.js`) is described on the GUI page; the
  pages for modules, connecting clients, CI use, users, the GUI, OpenID Connect sign-in, run-time settings and administration exist; the variables that
  select features (`MODULES`, `ADMIN_HOSTS`, `UI_ENABLED`) are explained. Every `rmctl` and
  `rmvault` command is covered by C2.
- **C7 One term per thing.** namespace, entry, version, token, user registry, knowledge
  base, vault. Do not alternate synonyms.

## Voice

- Plain verbs, sentence case, active voice, present tense. Say what a thing does, not how
  good it is.
- Limits and errors are stated plainly. No apologising, no marketing filler.
- Headings describe the content ("Rotate a token"), not a feeling.
- Body text stays under roughly 75 characters wide; the stylesheet sets the measure.

## Structure

`site/` holds the sources and `docs/` the generated output that GitHub Pages serves
(`main /docs`):

| Source | Output | Kind |
|---|---|---|
| `site/pages/index.md` | `docs/index.html` | landing page, hand-written |
| `site/pages/<name>.md` | `docs/<name>.html` | docs, hand-written |
| generated from code | `docs/reference-*.html` | reference pages (C1) |
| `site/assets/` | `docs/assets/` | stylesheet, logo, favicon |

To add a page: create `site/pages/<name>.md` with front matter (`title`, `nav`, `order`,
optional `description`), run `./run site`, commit `site/` and `docs/` together.

## Design (D, enforced on the generated output)

Distinct, calm, fast. Visual tokens live at the top of `site/assets/site.css`; nothing
else hard-codes a color or size.

- **D1 No external requests.** No CDN fonts or scripts, analytics, trackers or remote
  images. System font stacks only. The site works offline.
- **D2 Works without JavaScript.** Navigation and content never depend on it. The site
  ships none.
- **D3 Accessible.** One `h1` per page, a skip link, landmarks (`header`, `nav`, `main`,
  `footer`), a `lang` attribute, a `title` and description per page, visible keyboard
  focus, `prefers-reduced-motion` and `prefers-color-scheme` respected, images have
  `alt`, no information carried by color alone, text contrast at least 4.5:1 (checked on
  the stylesheet's token pairs).
- **D4 Responsive.** Readable from 320 px up; code blocks scroll instead of widening the page.
- **D6 The web interface obeys its own policy.** The assets under `src/ui/` (served at `/ui`
  under a strict Content-Security-Policy) contain no inline script, style or event handler, no
  `innerHTML`, `eval` or `document.write`, and no reference to another origin; the policy header
  in `src/ui.rs` starts from `default-src 'none'`. Unit tests in the service check the same
  things, so a violation fails twice.
- **D5 Small.** Each page under 60 KB of HTML and the stylesheet under 40 KB.

## Releases

A release is: the version in `Cargo.toml` raised, a `CHANGELOG.md` entry, `docs/`
regenerated, `./run ci` green, a tag `vX.Y.Z`. The mirror publishes tags with the commits.

## Guarding the public mirror

Sync to the public mirror happens on every commit, so mistakes must be stopped **before**
a commit reaches the canonical repository: `./run hooks` installs a pre-push hook that runs
`site_check.py --require-denylist`. A CI workflow in the canonical repository runs the same
checker without the private deny-list as a second line. Anything that slips through is a
rotate-and-rewrite incident, not a style issue.
