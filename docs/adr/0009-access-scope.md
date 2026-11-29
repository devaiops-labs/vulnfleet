# 0009. AccessScope: one scope filter, applied in SQL

- Status: accepted
- Date: 2026-11-29

## Context

Every dashboard read (lists, details, totals, charts, trends, search, filter options, and
exports) must return only data the caller may see. A filter applied after fetching, or in
the frontend, leaks through totals and timing; one forgotten query leaks everything.

## Decision

- `AccessScopeService.resolve(principal)` turns the caller into an `AccessScope`
  (`src/access/access-scope.ts`): `all` for platform admins, otherwise `restricted` with
  whole-cluster grants and namespace grants. No grants means nothing visible.
- `scopeCondition(scope, alias)` (`src/access/scope-sql.ts`) is the only code that turns a
  scope into SQL. It works on any table with `"clusterId"` and `namespace` columns:
  `vulnerability_reports`, `findings` (denormalized for this), and both snapshot tables.
  Values are bound parameters; the alias is validated.
- Every `DashboardRepository` method takes the scope as its first argument and ANDs the
  condition into each query, including counts and the CSV export.
- Cluster-scoped reports (`namespace = ''`) match only whole-cluster grants.
- Unique-CVE totals are computed with `COUNT(DISTINCT)` under the scope (never by summing
  per-namespace numbers); trends use the daily per-namespace CVE sets for the same reason.
- Out-of-scope identifiers answer like missing ones: a cluster or vulnerability outside the
  scope is 404, a filter on an out-of-scope cluster returns an empty list.
- `GRANT_SOURCE` reads the grants of every group the user belongs to
  (`GrantsRepository`, [ADR 0011](0011-groups-and-grants.md)). It runs on every request, so
  a change to a group, membership, or grant applies at the user's next request. With
  `AUTH_MODE=dev`, the `X-Vulnfleet-Dev-Grants` header turns the request into a restricted
  principal; it can only reduce access.

## Consequences

- New repositories that read reports must take an `AccessScope` and use `scopeCondition`;
  the integration tests in `dashboard-api.integration.test.ts` check every endpoint for leaks.
- `scope-sql.ts` is the one non-repository file allowed to import Prisma (eslint exception).
