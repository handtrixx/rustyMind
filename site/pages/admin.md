---
title: Administering rustyMind
nav: operate
order: 15
description: Who may change users and settings, how an agent or pipeline administers without holding an admin token, and how to get back in when sign-in is down.
---
# Administering rustyMind

Administering means changing who can get in (users, tokens, sign-in) and how the service behaves
(settings). That is the most powerful thing a client can do, so rustyMind separates three things:
**reading** the administration, **changing** it, and **granting authority**. This page is how they fit
together, and how automation fits in without holding a long-lived admin token.

## Three kinds of caller

| Caller | Can read users, audit, settings | Can change users and everyday settings | Can change who gets in |
|---|---|---|---|
| **Admin in a signed-in session** (the web GUI) | yes | yes | yes |
| **Operator token, with an elevation** | yes | yes, within limits (below) | no |
| **Operator token, no elevation** | yes | no | no |
| **Admin token** | yes | only when `ADMIN_REQUIRE_SESSION` is off | only when it is off |

*Reading* is the tools `admin_users`, `admin_audit`, `admin_config`, `admin_settings` and
`admin_elevations`. They stay open to tokens even with `ADMIN_REQUIRE_SESSION`, so an agent can look at
the system, report on it and prepare a change without being able to make it.
The changing tools are listed to an operator as well, so a client learns them once; calling one without an
elevation answers with the reason.

## Operators

An **operator** is a user with `"operator": true` (`rmctl users set agent-ops --operator`, the Operator
box in the GUI, or the field in the registry file). It is meant for the agent or pipeline that looks
after rustyMind. It is not an admin: no full read scope, no vault grants, no mirrors. Only an admin can
make a user an operator.

## Elevations

An **elevation** lets an operator's token change things for a limited time. A human admin grants it
from a signed-in session (with `ADMIN_REQUIRE_SESSION` on, only the GUI can):

```bash
# in the web GUI: Users, "Elevate" on the operator's row (minutes and a note)
rmctl elevate list                                                   # who holds one, until when
rmctl elevate end agent-ops                                          # early; the operator may end its own
rmctl elevate agent-ops --minutes 30 --note "move the docs repo"    # only with ADMIN_REQUIRE_SESSION off
```

- It lasts 1 to 720 minutes and ends by itself. A new grant replaces the old one.
- It is bound to the user, not to a token: rotating the token does not end it, deleting the user does.
- It is audited: `elevate` and `elevate-end`, with who granted it and the note. Every change made while
  it was in force carries the operator's name.
- With `ADMIN_REQUIRE_SESSION` off an operator is not held back at all. Turn the setting on when you
  want a human in the loop.

### What an elevation grants

**Operations, not authority.** While elevated, a token may:

- change the everyday settings (write repositories, bundles, limits, and so on);
- create users with ordinary scopes and change the scopes of ordinary users.

It may not:

- change the `admin` or `operator` flag of anyone, change an admin or operator user, or map OIDC
  identities to a user;
- change the settings that decide who gets in: `OIDC_*`, `AUTH_FAIL_*`, `MODULES`, `ADMIN_HOSTS`,
  `VAULT_HOSTS`, `ADMIN_ALLOWED_CIDRS`, `VAULT_ALLOWED_CIDRS`, `TRUSTED_PROXIES` and
  `ADMIN_REQUIRE_SESSION` (the Settings page marks them **session only**);
- rotate tokens or delete users, re-wrap vault keys, or grant an elevation;
- use the mirrors, which stay admin only.

Those need an admin in a signed-in session, so a stolen operator token can never widen its own power
or switch off the rule that protects it.

## A setup that works for agents

1. Keep `ADMIN_REQUIRE_SESSION=true`. Admins sign in through your identity provider (with its second
   factor); no admin token is stored anywhere.
2. Create one operator per automation, for example `agent-ops`, and store its token in the place your
   secrets live (the vault is a good one). It can read everything it needs to answer questions about
   the system.
3. When the agent needs to change something, the human elevates it for as long as the task takes.
4. Afterwards, check the audit log: `rmctl audit --user agent-ops`.

## Break-glass: when sign-in is not available

If the identity provider is down or the only admin has lost access, edit the files on the host:

- remove `ADMIN_REQUIRE_SESSION` from the settings file (`settings.json`, next to the vault
  database); it is picked up within a few seconds and token administration works again;
- or edit the user registry to add an admin or an operator, or to rotate a token (see
  [Users and tokens](users.html)).

Anyone who can write those files on the host can do this, which is why they are mode 600 and part of
the backup. Switching the rule back on needs a signed-in session, so a break-glass fix cannot be
forgotten silently.

## Where each part is described

- Users, tokens and the registry file: [Users and tokens](users.html).
- Settings, the settings file and the lock-out check: [Change settings at run time](settings.html).
- Sign-in and step-up: [Sign in with OpenID Connect](oidc.html).
- The reasoning and the limits of the model: [Security model](security.html).
