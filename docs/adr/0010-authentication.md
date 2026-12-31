# 0010. Local accounts, optional OpenID Connect, and server-side sessions

- Status: accepted; single sign-on configuration and the first admin amended by
  [ADR 0017](0017-sso-settings-in-the-portal.md) (0.3.0)
- Date: 2026-11-29

## Context

Vulnfleet must work without an identity provider (small teams, air-gapped installs, the
first admin of a new install) and also with the organization's Keycloak. Single sign-on
is optional; local accounts must always be possible. The browser must never hold an
access or ID token, and an admin must be able to cut off a user immediately.

## Decision

- **Two sign-in methods, one session model.** `AUTH_MODE=session` (the default) offers
  local accounts (`LOCAL_LOGIN_ENABLED`, default on) and, when `OIDC_ENABLED=true`,
  OpenID Connect. At least one must be enabled. Both create the same server-side session.
- **Users table.** `provider` is `LOCAL` (username, Argon2id password hash) or `OIDC`
  (issuer + `sub`, never a password). CHECK constraints enforce the fields of each
  provider; local usernames are unique case-insensitively (expression index).
- **Passwords.** Argon2id from Node's built-in `crypto.argon2` (m=19 MiB, t=2, p=1, the
  OWASP baseline), stored as a PHC string, rehashed on sign-in when the parameters grow.
  12 to 256 characters, not equal to the username. Every failure answers "Invalid
  username or password" after the same work (a dummy verification for unknown users).
  `LOGIN_MAX_FAILURES` (5) failures in a row lock the account for `LOGIN_LOCK_MINUTES`
  (15); an admin password reset unlocks it. Admin-set passwords are temporary by default:
  the user must change them before any other route answers.
- **Sessions.** A 256-bit random token in an `HttpOnly`, `SameSite=Lax`, `Secure` cookie
  (`__Host-vulnfleet_session`); the database stores only its SHA-256. Each request checks
  the absolute expiry (`SESSION_ABSOLUTE_HOURS`, 12), the idle timeout
  (`SESSION_IDLE_MINUTES`, 30) and that the user is still enabled. Disabling a user,
  resetting their password, or changing one's own password deletes the other sessions at
  once. The collector's retention job purges expired sessions and login flows. No Redis:
  PostgreSQL is already required and the load is one indexed read per request.
- **OpenID Connect as a backend-for-frontend** with `openid-client`: authorization code
  flow with PKCE S256, `state` and `nonce`, kept server-side in `oidc_login_flows` (keyed
  by the hash of a short-lived cookie, single use). The redirect URI and the post-login
  destination come from `PUBLIC_URL` and a relative-path check, never from request
  headers. Users are matched by (issuer, `sub`); name and email are refreshed at every
  sign-in. The ID token is stored encrypted (AES-256-GCM, bound to the session id) only to
  end the provider session at logout (RP-initiated logout). Back-channel logout tokens
  are verified with `jose` against the provider's JWKS. Plain HTTP issuers are accepted
  only for `localhost` and `*.localhost`; TLS verification is never disabled.
- **First admin.** Either the CLI (`node dist/cli.js users create --username admin
--admin`, password from standard input, never an argument) or `BOOTSTRAP_ADMIN_SUBS`,
  the `sub` values of single sign-on users made platform admins at every sign-in.
  At least one enabled admin must remain; admins cannot disable or demote themselves.
- **CSRF.** The `X-Vulnfleet-CSRF` header ([ADR 0008](0008-csrf-header.md)) is required on
  every state-changing request, sign-in included; when the browser sends `Origin`, it must
  equal `PUBLIC_URL`, and `Sec-Fetch-Site: cross-site` is refused. Only the back-channel
  logout endpoint (server to server, signed payload) is exempt.
- **Access comes from groups** ([ADR 0011](0011-groups-and-grants.md)). A signed-in user
  who is not a platform admin and belongs to no group sees no data.

## Consequences

- Passwords and tokens never reach logs or audit records; sign-in attempts are audited
  (`user.login`, `user.login_failed` with a reason, `user.logout`, user administration).
- Lockout per account lets an attacker lock out a known username for 15 minutes. The web's
  nginx also limits sign-in attempts per client address (ADR 0014).
- Safari does not accept `Secure` cookies on `http://localhost`; local development uses a
  Chromium-based browser or Firefox, or sets `SESSION_COOKIE_SECURE=false` (refused in
  production).

## Update (0.10.0)

Scripts use read-only API tokens instead of a session ([ADR 0026](0026-api-tokens.md)).
