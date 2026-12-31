# 0001. Monorepo and stack versions

- Status: accepted
- Date: 2026-11-28

## Context

Vulnfleet has a backend with two processes, a frontend, and shared validation schemas.
CLAUDE.md asks for the latest stable version of each dependency, checked at install time.
Several "latest" versions turned out to be incompatible with each other in November 2026.

## Decision

- pnpm workspaces (`apps/*`, `packages/*`), pnpm 12.31.0 pinned through `packageManager`
  and installed explicitly in images (Node 25+ no longer bundles Corepack).
- Node.js 26 LTS (26.13.1 at the time of writing) locally and in images.
- **TypeScript 6.0**, not 7.0: `typescript-eslint` 8.x supports TypeScript `<6.1` and
  `@nestjs/swagger` 12 declares a peer of `^5.5 || ^6`. Revisit when both support 7.x.
- **Prisma 7.10.1**: the npm `latest` tag of `prisma` points to an 8.0 release candidate,
  while `@prisma/client` latest is 7.10.1. We use the stable 7.x line for both.
  Prisma 7 prints a "supported Node versions" notice on Node 26 during install; the
  client, migrations, and tests run correctly on Node 26.
- **ESLint 10** with `typescript-eslint` strict type-checked rules.
  `eslint-plugin-jsx-a11y` does not support ESLint 10 yet and is not installed; accessibility
  is covered by Testing Library role queries and Playwright for now. Revisit in Phase 2.
- `nestjs-zod` does not support NestJS 12; Zod validation pipes are implemented in-house
  when the first endpoint with input arrives (Phase 1).
- shadcn/ui components are vendored in `apps/web/src/components/ui` (the shadcn
  registry was not reachable from the build environment); `components.json` allows
  using the CLI later.
- Dependency install scripts are deny-by-default (`allowBuilds` in `pnpm-workspace.yaml`).

## Consequences

Version constraints are documented here; upgrades to TypeScript 7 and Prisma 8 are
deliberate future changes. The lockfile pins every resolved version.

## Update (0.10.0)

Checked again on 2026-12-31. TypeScript stays on 6.0: `typescript-eslint` 8.79 supports
TypeScript below 6.1. Prisma stays on 7.10.1: the Prisma 8 CLI (8.0.1) came out on 2026-12-22,
but the latest `@prisma/client` and `@prisma/adapter-pg` are still 7.10.1.
