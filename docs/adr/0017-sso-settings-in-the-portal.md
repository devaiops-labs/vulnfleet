# 0017. Single sign-on configured in the portal, and no automatic admins

- Status: accepted
- Date: 2026-12-03
- Amends: [ADR 0010](0010-authentication.md)

## Context

Up to 0.2.1, single sign-on was configured with environment variables (`OIDC_ENABLED`,
`OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_DISPLAY_NAME`,
`OIDC_SCOPES`). Changing it meant editing the deployment and restarting, the person who
manages access was rarely the one who manages the deployment, and nothing checked the
values before people tried to sign in.

`BOOTSTRAP_ADMIN_SUBS` made the listed single sign-on users platform admins at every
sign-in, and `docker-compose.yml` set it by default to the development realm's `alice`.
A tester signing in through Keycloak therefore became a platform admin, and saw every
cluster, without anyone granting anything. That contradicts the rule that a new user has
access to nothing.

## Decision

- **Settings in the database.** Table `sso_settings`, one row for now (`id = 1`), with a
  `providerType`. The supported types are `SSO_PROVIDER_TYPES` in `packages/shared`: today
  only `keycloak-oidc`, shown as "Keycloak (OpenID Connect)". A new type adds an entry, its
  form fields, and its probe; the sign-in flow stays OpenID Connect. Platform admins edit
  it in System > Settings > Single sign on (`/api/v1/admin/settings/sso`).
- **The client secret** is encrypted with AES-256-GCM and `TOKEN_ENCRYPTION_KEYS`, like
  cluster tokens, with associated data bound to the row, and re-encrypted with the active
  key when read with an older one. It is write-only: the API answers `clientSecretSet`,
  the form leaves it empty, and the audit log only records that it was replaced. A stored
  secret is reused (test or save without retyping it) only for the same issuer URL and
  client ID, so it cannot be sent to another server by changing the URL.
- **Test before enable.** `POST /admin/settings/sso/test` reads the discovery document and
  checks the client credentials by redeeming an authorization code that cannot exist: the
  token endpoint authenticates the client first, so Keycloak answers 401
  (`unauthorized_client` or `invalid_client`) for a wrong client ID or secret and 400
  `invalid_grant` for right ones; nothing is issued. (A `client_credentials` probe was
  rejected: Keycloak answers 401 to it for a client without a service account, the normal
  setup, so it cannot tell right credentials from wrong ones.) Saving with
  `enabled: true` runs the same test and refuses (422) settings that fail it. The issuer
  must be `https` (plain `http` only for `localhost` and `*.localhost`) without
  credentials, query or fragment, and link-local and metadata addresses are refused.
- **No cache across replicas.** Every sign-in, callback, logout, and `/auth/config` reads
  the row (one indexed read); only the discovery document is cached in memory, keyed by
  issuer, client, and a hash of the secret. A change applies on every api replica at once.
- **Sessions.** Turning single sign-on off, removing it, or changing the issuer or client
  deletes the single sign-on sessions. Users and their groups are kept.
- **Sign-in page.** `/api/v1/auth/config` returns `oidc: { buttonLabel, autoRedirect }`.
  The button shows the configured text. With `autoRedirect`, the web sends visitors
  straight to the provider and hides the local form, except at `/login?local=1` (linked
  under the button), after a failed sign-in (`?error=`), and after a sign-out
  (`?signedOut=1`), so there is no redirect loop. Local accounts are never turned off by
  this option: it only changes the page.
- **Break glass.** `node dist/cli.js sso disable` (in the api container) turns single
  sign-on and the redirect off. `LOCAL_LOGIN_ENABLED=false` now means "local accounts stop
  working once single sign-on is enabled": until then they work, so a new installation
  can always be set up, and the startup check "at least one sign-in method" is gone.
- **Roles are never automatic.** A single sign-on user is created without any role or
  grant, and signing in again only refreshes the profile (username, name, email). The first
  platform admin is a local account created with the CLI; every other admin is promoted in
  System > Users (audited as `user.updated`). `BOOTSTRAP_ADMIN_SUBS` is ignored with a
  warning. Token claims and Keycloak roles are not read for authorization.
- **Upgrade from 0.2.** At api startup, if the `OIDC_*` variables are set and the table is
  empty, they are imported once (enabled, button text "Sign in with <OIDC_DISPLAY_NAME>"),
  audited as `sso.imported`, and ignored from then on, with a warning to remove them. The
  migration demotes single sign-on platform admins that have no audited promotion
  (`user.updated` with `isPlatformAdmin` to `true`), only when an enabled local platform
  admin remains, and records each demotion in the audit log.

## Consequences

- Access to single sign-on settings follows the platform admin role, and every change is in
  the audit log (`sso.updated`, `sso.deleted`, `sso.imported`).
- Losing `TOKEN_ENCRYPTION_KEYS` now also loses the client secret: enter it again.
- Installations that relied on `BOOTSTRAP_ADMIN_SUBS` need a local platform admin (CLI) to
  promote people after the upgrade. If no local admin exists, the migration keeps the
  single sign-on admins so the installation is not left without one.
- Promotions older than the audit retention (one year by default) cannot be told apart
  from automatic ones; the product is younger than that.
- The issuer host is checked before DNS resolution only; a hostname resolving to a
  metadata address is not caught. The setting is restricted to platform admins.
- The Helm chart's `oidc.*` values are deprecated (import only). The api's egress to the
  identity provider is opened by `networkPolicy.oidc.to` alone.

## Update (0.10.0)

With automatic redirect, the browser shows a full-page loading screen (branding, progress,
"Redirecting to sign-in") until Keycloak opens, instead of the sign-in card. The menu and
header no longer appear before the session is checked. When the redirect takes more than 6
seconds, the screen offers a link to continue and, with local sign-in on, the local form.
Nothing changes after a sign-out or a failed sign-in: the sign-in card is shown, without
redirecting.
