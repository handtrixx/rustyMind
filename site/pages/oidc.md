---
title: Sign in with OpenID Connect
nav: use
order: 65
description: Let people sign in to the rustyMind web GUI with your identity provider, with step-up for secrets and throttling of failed logins.
---
# Sign in with OpenID Connect

People can sign in to the [web GUI](gui.html) with your identity provider (Keycloak, Authentik, Entra
ID, Google Workspace, any OpenID Connect provider) instead of pasting a token. That is what makes
it reasonable to serve the vault and the GUI on a public name: the provider handles passwords and
multi-factor authentication, and rustyMind decides what the person may do.

Machines keep using tokens. OpenID Connect is for people, and a session works on the REST door and
the GUI only, never on the MCP endpoints.

## How it fits together

1. The person opens the GUI and chooses **Sign in with your identity provider**.
2. rustyMind redirects the browser to the provider (authorization code flow with PKCE, `state` and
   `nonce`).
3. After authenticating, the provider sends the browser back to `/auth/callback` with a code.
4. rustyMind exchanges the code, verifies the ID token, and looks the identity up in the user
   registry. **Nothing is created from a login**: an identity that no registry user lists is refused.
5. The browser receives a signed session cookie that scripts cannot read. From then on the session
   acts as that registry user, with that user's modules, scopes and vault access.

## Configure the provider

Register a client for rustyMind at your provider:

- **Client type:** confidential (with a client secret) or public. PKCE is always used.
- **Flow:** authorization code (standard flow).
- **Redirect URI:** `https://kb.example.com/auth/callback`, exactly.
- **Scopes:** `openid` and `email`.
- In Keycloak: create the client in your realm, turn on client authentication, enable the standard
  flow only, set the redirect URI, and set the PKCE method to `S256`. To require a second factor for
  this client only, see [Require multi-factor authentication](#require-multi-factor-authentication).

## Configure rustyMind

```bash
OIDC_ISSUER=https://idp.example.com/realms/main
OIDC_CLIENT_ID=rustymind
OIDC_CLIENT_SECRET=<client secret>
OIDC_REDIRECT_URL=https://kb.example.com/auth/callback
SESSION_SECRET=<at least 32 random characters>
```

`OIDC_ISSUER` switches the feature on. The server reads the provider's discovery document from
`<issuer>/.well-known/openid-configuration` and refuses an issuer that is not `https` (except
localhost, or when `OIDC_ALLOW_INSECURE_ISSUER=true` for a test provider). A half configuration stops
the service at start with a message. Every variable is in the [configuration reference](reference-config.html).

`SESSION_SECRET` signs the session cookies. Without it a new key is made at each start and everyone
is signed out when the service restarts.

## Map identities to users

Add the identities that may sign in as a user to the user's `oidc` list. There are two forms:

| Form | Matches |
|---|---|
| `sub:<subject>` | the provider's stable subject identifier of the person (preferred) |
| `email:<address>` | the e-mail address, compared case-insensitively, and only when the provider marks it verified |

```bash
rmctl users set anna --oidc "sub:5f0c1b9e-1a2b-4c3d-9e8f-001122334455"
rmctl users set anna --oidc "email:anna@example.com"
```

The Users page of the GUI has the same field. An identity that matches no user, or more than one,
is refused, and the refusal is written to the audit log. Several identities can map to one user;
one identity cannot map to two users.

## Sessions, CSRF and step-up

- A session lasts `OIDC_SESSION_SECONDS` (default 8 hours) and ends after `OIDC_IDLE_SECONDS` without
  a request (default 30 minutes).
- The cookie is HttpOnly and SameSite=Lax, and behind HTTPS it is `Secure` and carries the `__Host-`
  prefix. A state-changing request must also carry the session's CSRF value in `X-RM-CSRF`, and when
  the browser sends an `Origin` header it must be the host that was addressed. The GUI does both.
- **Step-up.** Showing a secret, changing a vault entry or who can read it, rotating a token, managing
  users and running the mirrors are allowed only `OIDC_STEPUP_SECONDS` (default 10 minutes) after the
  person last authenticated at the provider. Later the GUI sends them back to the provider with
  `prompt=login`. Set it to `0` to turn step-up off. Listing and reading the knowledge base do not
  need it.

## Require multi-factor authentication

Multi-factor authentication is enforced at the provider, in the login flow of the client you registered
for rustyMind. A provider reuses an existing single-sign-on session without running that flow again, so
set `OIDC_FORCE_LOGIN=true`: every sign-in then starts fresh at the provider (`prompt=login`,
`max_age=0`), the flow with the second factor runs, and rustyMind checks the authentication time in
the ID token. **Keycloak recipe**, checked against Keycloak 26 with a real browser login. Do this for this client only,
so no other application in the realm changes:

1. Copy the realm's `browser` authentication flow to a new flow, for example `browser-rustymind`.
2. In the copy, set the `Cookie` execution to Disabled, set `Browser - Conditional 2FA` to Required,
   and inside it disable both conditions and the recovery-code form and set `OTP Form` to Required.
3. In the client's Advanced settings, under authentication flow overrides, bind the browser flow to
   the copy.
4. Set `OIDC_FORCE_LOGIN=true` in rustyMind.

A person who has no authenticator yet is taken through the one-time-code setup at their first login;
afterwards every sign-in asks for the password and a code, a wrong code is refused, and an existing
single-sign-on session at Keycloak does not skip it. Keycloak does not put an `amr` claim into the ID
token by default, so the flow, not `OIDC_REQUIRE_AMR`, is what enforces the second factor there.

If your provider says in the ID token how a
person authenticated, rustyMind can check it too:

- `OIDC_REQUIRE_AMR=otp,mfa` accepts a login only when the token's `amr` claim contains one of
  those values.
- `OIDC_REQUIRE_ACR=2` accepts a login only when the token's `acr` claim is one of those values.

These only help when your provider puts those claims into the ID token. If it does not, a login
that cannot satisfy them is refused, so test with a real login before you rely on them.

## Throttling failed logins

Failed authentications (a wrong token, a refused sign-in) are counted per client address. After
`AUTH_FAIL_LIMIT` of them (default 20) within `AUTH_FAIL_WINDOW_SECONDS` (default 5 minutes), that
address gets `429 Too Many Requests` with `Retry-After`, even with a valid token. The address is the
first `X-Forwarded-For` hop, so the reverse proxy must set that header itself.

## The routes

| Route | Purpose |
|---|---|
| `GET /auth/status` | whether sign-in is configured and whether this browser has a session (the GUI uses it) |
| `GET /auth/login` | start a sign-in; `return` is a path on this site, `reauth=1` asks the provider to prompt again |
| `GET /auth/callback` | where the provider sends the browser back with a code |
| `POST /auth/logout` | end the session; needs the session's CSRF header |

They follow `ALLOWED_HOSTS` like everything else and need no token.

## What it does not do

- It does not sign you out of the identity provider. Signing out of rustyMind ends its own session;
  the provider's session may let the next sign-in happen without a prompt.
- It does not read groups or roles from the token. Who may do what is decided by the user registry.
- It supports one provider.
- It does not change how the vault is encrypted: the server still holds every token (see the
  [security model](security.html)), and a session acts through the registry user's token.
