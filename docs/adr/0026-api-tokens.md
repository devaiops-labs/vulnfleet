# 0026. Read-only API tokens for automation

- Status: accepted
- Date: 2026-12-31

## Context

Scripts, dashboards, and pipelines need the data of the portal. The only way in was a session
cookie ([ADR 0010](0010-authentication.md)), so people would have to store the password of a
real user in a pipeline, with all the access of that user.

## Decision

- **Managed by platform admins** in System > Settings > API tokens
  (`/api/v1/admin/api-tokens`). A token belongs to the installation, not to a person: it
  keeps working when its author leaves, and any admin can delete it.
- **Format** `vfl_` plus 32 random bytes in base64url. Secret scanners can recognize the
  prefix. Only the SHA-256 hash is stored (the value is random, so a slow hash adds nothing);
  the token is shown once, and the list shows its first 8 characters.
- **Read-only, deny by default.** A token is accepted only for `GET` on routes marked
  `@AllowApiToken()`: the reports, their totals, exports, and PDFs. Every other route answers
  403, so a new route is closed until someone opens it. A token never opens the System area.
- **Access** is every cluster, or the union of the grants of the chosen groups
  ([ADR 0011](0011-groups-and-grants.md)), read on every request. It goes through the same
  `AccessScope` ([ADR 0009](0009-access-scope.md)) as a user. A token whose groups were
  deleted sees nothing.
- **Expiry is required**, at most 366 days ahead. Expired tokens stay listed until deleted.
- **`Authorization: Bearer vfl_...` decides alone**: an invalid token answers 401 even with a
  valid session cookie. Other `Authorization` headers are ignored, so a proxy with Basic
  authentication in front of the portal keeps working. No CSRF header is needed: browsers
  never send this header by themselves, and tokens only read.
- **Audit**: `api_token.created` and `api_token.deleted`, without the token. Exports made with
  a token are audited with the actor `token:<name>`. The last use is recorded at most once a
  minute.

## Consequences

- No writes through tokens. Automation that registers clusters is not covered.
- A leaked token reads what it was granted until it is deleted or expires; deleting it works
  from the next request.
- Each request with a token is one indexed query more than a request with a session.
