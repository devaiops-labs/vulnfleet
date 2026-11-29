# 0004. Collector locking on a dedicated connection

- Status: accepted
- Date: 2026-11-28

## Context

The collector uses a PostgreSQL advisory lock per cluster to prevent concurrent syncs,
including across collector replicas. Session-level advisory locks belong to the
connection that took them. Prisma uses a connection pool, so a lock taken through
Prisma may be released on a different connection, or held by a pooled connection that
is reused by unrelated work.

## Decision

Advisory locks are taken with `pg_try_advisory_lock` on a dedicated `pg` client,
outside the Prisma pool, that is held for the whole sync of that cluster and released
with `pg_advisory_unlock` (or implicitly when the connection closes, for example if the
process dies). Implemented in Phase 1.

## Consequences

Each concurrent sync holds one extra database connection. `SYNC_CONCURRENCY` must be
sized together with `DATABASE_POOL_MAX` and the server's `max_connections`.
