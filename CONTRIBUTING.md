# Contributing to Vulnfleet

Thank you for helping improve Vulnfleet. This guide explains how to report problems, propose
changes, and get a pull request merged. By taking part you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

- **Report a bug** with the [bug report form](https://github.com/devaiops-labs/vulnfleet/issues/new/choose).
- **Suggest a feature** with the feature request form. For large changes, please open an
  issue before writing code so we can agree on the approach.
- **Improve the documentation**: typos, unclear steps, and missing examples are all welcome.
- **Ask a question** in [GitHub Discussions](https://github.com/devaiops-labs/vulnfleet/discussions).

**Security vulnerabilities must not be reported in public issues.** Follow [SECURITY.md](SECURITY.md).

## Development setup

Requirements:

- Node.js 26 (see `.nvmrc`)
- pnpm 12.23.0: `npm install --global pnpm@12.23.0`
- Docker with Compose v2 (integration tests use Testcontainers)
- Optional: `helm`, `kubeconform`, `kind`, and `kubectl` for the chart and kind tests

On Windows, work inside WSL 2 and keep the repository in the Linux file system.

```bash
git clone https://github.com/<your-user>/vulnfleet.git
cd vulnfleet
pnpm install
pnpm setup:env                        # .env with a random development key
docker compose up -d postgres keycloak
pnpm db:migrate
pnpm dev                              # api :3000, collector :3001, web :5173
```

`AUTH_MODE=dev` (the `.env.example` default) treats every request as a platform admin, so you
can work on the UI without signing in. It is refused when `NODE_ENV=production`.

## Repository layout

```
apps/api            NestJS backend: api and collector entrypoints, Prisma schema and migrations
apps/web            React + Vite frontend, nginx configuration
packages/shared     Zod schemas and types shared by api and web
deploy/helm         Helm chart for the central portal
deploy/cluster-rbac Read-only RBAC applied to each monitored cluster
deploy/keycloak     Development realm used by docker compose
docs/adr            Architecture decision records
docs/security       Security and load test report
e2e                 Playwright end-to-end tests
scripts             Development, Helm, and kind test scripts
```

[CLAUDE.md](CLAUDE.md) describes the architecture rules and conventions in detail (it also
guides AI coding assistants). The most important ones:

- Everything is in English: UI, API messages, logs, code, comments, commits, and docs.
- The api never calls a cluster; only the collector does. Controllers never access Prisma directly.
- Every dashboard query is limited by the caller's access scope (`docs/adr/0009`).
- Every new route is covered by the route inventory test: it needs a session unless it is
  explicitly public, and `/api/v1/admin` routes need the platform admin role.
- Validate all input with Zod schemas from `packages/shared`.
- Test fixtures contain no real data: use `example.com`, `registry.example.com`, AWS's
  documentation account `123456789012`, and CVE ids in the `CVE-2099-*` range.
- Never commit secrets. Only `.env.example` is committed, with development-only values.

## Making a change

1. Fork the repository and create a branch from `main`, for example `fix/stale-cluster-badge`.
2. Make your change, with tests. Bug fixes need a test that fails without the fix.
3. Run the checks:

   ```bash
   pnpm lint
   pnpm format:check     # or pnpm format to fix
   pnpm typecheck
   pnpm test
   pnpm build
   ```

   When you touch the chart, also run `pnpm test:helm`. When you touch the UI or nginx, run
   `pnpm test:e2e` against `docker compose up --build`.

4. Update `.env.example`, the README, `deploy/helm/README.md`, and `CHANGELOG.md` (under
   _Unreleased_) when behavior or configuration changes. Record significant design decisions
   as a new ADR in `docs/adr` (copy `0000-template.md`).
5. Open a pull request and fill in the template.

Maintainers release by tagging `main`; see [RELEASING.md](RELEASING.md).

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) in small, focused commits:

```
feat(dashboard): filter findings by image
fix(collector): retry on 429 with Retry-After
docs(helm): document the ServiceMonitor values
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`.

### Database migrations

Change `apps/api/prisma/schema.prisma`, then create a migration with
`pnpm --filter @vulnfleet/api exec prisma migrate dev --name <short_name>`. Never edit a
migration that has been released; add a new one.

### Dependencies

Use the latest stable version of a dependency unless an ADR records why not, and commit the
updated `pnpm-lock.yaml`. Install scripts are blocked by default (`allowBuilds` in
`pnpm-workspace.yaml`); allowing a new one needs a reason in the pull request. New runtime
services (a cache, a queue, ...) need an issue and agreement first. Dependencies must have a
license compatible with Apache-2.0 (no GPL or AGPL).

## Pull request review

- CI must pass (lint, format, typecheck, tests, build, Helm chart).
- A maintainer reviews every pull request. Expect questions; they are not a rejection.
- Pull requests are squash-merged, so the title should be a Conventional Commit message.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), the license of this project.
