# 0002. ECMAScript modules everywhere

- Status: accepted
- Date: 2026-11-28

## Context

NestJS 12 ships as ESM (`"type": "module"`), `openid-client` 6 is ESM-only, and the
Prisma 7 `prisma-client` generator emits ESM. Mixing CommonJS and ESM would require
workarounds in builds and tests.

## Decision

- Every package uses `"type": "module"` and TypeScript `module: nodenext` (backend and
  shared) or `bundler` (web, built by Vite).
- Relative imports in the backend use explicit `.js` extensions.
- The Prisma client is generated as ESM into `apps/api/src/generated/prisma`
  (`importFileExtension = "js"`), compiled with the rest of the backend, and not committed.
- NestJS dependency injection uses explicit `@Inject()` tokens on constructor parameters,
  so it does not depend on `emitDecoratorMetadata` support in every tool. Decorator
  metadata is still emitted by `tsc` (build), SWC (Vitest), and `@swc-node/register` (dev).

## Consequences

No CJS interop layer is needed. Tools that cannot emit decorators (for example Node's
built-in type stripping) cannot run the backend sources directly; development uses
`@swc-node/register`.
