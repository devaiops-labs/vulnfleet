# 0003. One backend image, two processes, separate migration target

- Status: accepted
- Date: 2026-11-28

## Context

CLAUDE.md requires the same backend image to run as `api` or `collector`, and
migrations to run in a separate Job, never at replica startup.

## Decision

- `apps/api/Dockerfile` has a default `runtime` target used for both processes:
  `node dist/main.js` (api, default) and `node dist/collector.js` (collector).
- The collector also listens on `COLLECTOR_HEALTH_PORT` for `/health/live` and
  `/health/ready` (and, in Phase 5, metrics).
- Migrations use the `migrate` target of the same Dockerfile, which adds the Prisma CLI.
  The CLI pulls about 200 MB of dependencies (Studio, PGlite) that the api and collector
  never need, so it is kept out of the runtime image (443 MB vs 891 MB uncompressed).
- Node runs as PID 1 and handles SIGTERM through NestJS shutdown hooks. The process
  spawns no children, so no init process (tini) is needed. npm, npx, and yarn are removed
  from the runtime image.

## Consequences

Two images are published per release (`vulnfleet-api`, `vulnfleet-api-migrate`), always
built from the same commit and tag.
