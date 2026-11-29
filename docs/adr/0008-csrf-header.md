# 0008. CSRF protection with a custom request header

- Status: accepted
- Date: 2026-11-28

## Context

Phase 3 authenticates the browser with an `HttpOnly`, `SameSite=Lax` session cookie.
Cookies are sent automatically, so every state-changing request needs CSRF protection.
The admin API already exists in Phase 1, behind `AUTH_MODE=dev`.

## Decision

Every `POST`, `PUT`, `PATCH`, and `DELETE` must carry the header `X-Vulnfleet-CSRF: 1`;
otherwise the request is rejected with 403 before any handler runs. A cross-site form or
a simple request cannot set a custom header, and a cross-site `fetch` that sets it needs
a CORS preflight, which the api does not allow. The check applies in every auth mode, so
the web client and tests behave the same now and after Phase 3.

## Consequences

- The web client adds the header to every mutating request.
- Phase 3 combines it with `SameSite=Lax` and an `Origin` check; a token-based scheme is
  not required as long as CORS stays closed.
