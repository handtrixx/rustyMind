---
title: Change settings at run time
nav: use
order: 66
description: Change what rustyMind does with the CLI or the web GUI, saved in a settings file, without editing environment variables or restarting.
---
# Change settings at run time

What rustyMind should do is something you decide, not something to bake into a container's environment.
Modules, write repositories, file bundles, host rules, sign-in and the throttle for failed logins are
**settings**: you change them with the CLI or the web GUI, they are checked, saved in a **settings file**,
and most of them apply at once. The environment keeps the deployment plumbing (ports, paths, URLs) and
the secrets.

## Where a value comes from

For every setting, rustyMind uses the first of these that exists:

1. the **settings file**, for the keys you changed;
2. the **environment variable** of the same name;
3. the built-in **default**.

So an installation that only uses environment variables keeps working unchanged, and a setting you
change from the CLI or the GUI overrides its environment variable from then on. Resetting a setting
removes it from the file, and the environment value (or the default) applies again. The Settings page
and `rmctl config list` show, for each setting, which of the three is in effect.

The file is `settings.json` next to the audit database (`SETTINGS_FILE` changes the path). It is mode
600, written atomically, and contains no secrets. [Secrets](#what-stays-in-the-environment) are not
settings. The list of settings is in the [settings reference](reference-settings.html).

## Change a setting

From a shell, with an admin token:

```bash
rmctl config list                                   # every setting: value, source, restart needed
`rmctl config get WRITE_REPOS`
rmctl config set WRITE_REPOS acme/kb-main,acme/kb-team
rmctl config set OIDC_STEPUP_SECONDS 300
rmctl config set DIST_BUNDLES skills=acme/agent-config:skills
rmctl config unset WRITE_REPOS                      # back to the environment value or the default
```

In the web GUI, the **Settings** page has one row per setting with an input of the right type, where
the value comes from, and Save and Reset buttons. From a script or an agent, the admin tools
`admin_settings`, `admin_setting_set` and `admin_setting_unset` do the same (see the
[tool reference](reference-tools.html)).

Values are typed the way you would type them: lists are comma-separated, switches are `true` or
`false`, numbers are whole numbers. An empty value for a list means an empty list.

## What happens when you save

- **The whole configuration is validated first.** A bundle spec that does not parse, a half-filled
  sign-in configuration, a number where text is expected: the change is refused with a message and
  nothing is saved or applied.
- **It applies at once.** Write repositories, host rules, bundles, the throttle and the sign-in
  settings are read live, so the next request already uses them.
- **A few settings need a restart** (`MODULES`, `UI_ENABLED`): they are saved, marked on the Settings
  page and in `rmctl config list`, and take effect when the service restarts.
- **You cannot lock yourself out.** A change that would stop the host, the address or the kind of
  sign-in you are using from reaching the admin module is refused: a host list without your host, an
  address range without your address, or `ADMIN_REQUIRE_SESSION` switched on from a token.
- **Who gets in is for a signed-in admin.** The settings that decide who may reach the service
  (`OIDC_*`, `AUTH_FAIL_*`, `MODULES`, the host and address rules, `TRUSTED_PROXIES`,
  `ADMIN_REQUIRE_SESSION`) are marked **session only** on the Settings page: an operator's elevated
  token cannot change them. See [Administering rustyMind](admin.html).
- **It is audited.** Every change writes `setting-set` or `setting-unset` with the name of the setting
  and who made it, never the value.
- **It needs a recent sign-in.** With OpenID Connect sessions, changing a setting counts like
  managing users: after the step-up window the GUI asks you to authenticate again. Token clients are
  not affected.

## Edit the file by hand

You can edit `settings.json` directly; rustyMind notices within a few seconds and applies the file
if it is valid:

```json
{"settings": {"WRITE_REPOS": ["acme/kb-main"], "OIDC_STEPUP_SECONDS": 300}}
```

A file that is not valid JSON, or that holds a value that would not pass validation, is ignored and
logged; the settings in effect stay as they were. This is also the way out if a setting ever makes the
service unreachable: set or remove the key in the file. Emptying the file (`{"settings": {}}`) returns
every setting to its environment value or default.

## What stays in the environment

- **Plumbing:** ports, file paths, URLs of the git host, Redis and the embeddings endpoint, the
  allowed host names of the listener.
- **Secrets:** tokens, the OpenID Connect client secret, the session secret, passwords. They are never
  stored in the settings file and never shown; the Settings page lists them only as set or not set.

## Back it up

`tools/ops/vault-backup.py` (legacy filename) copies the settings file next to the audit snapshot
when there is one, so a restore brings the configuration back too.
