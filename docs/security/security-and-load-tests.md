# Security and load test report

Date: 2026-11-29. Environment: one 4 vCPU / 16 GB machine running PostgreSQL 18, the api,
and the test tools together (pessimistic: production runs the database separately).

## Security tests

| Test                                                                                                                                                                                                                                                                                                                                                           | How to run                                          | Result                                                                                                                                                                                                                                                                |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Route inventory: every registered route needs a session (401) unless listed as public; every `/api/v1/admin` route answers 403 to non-admins and reaches no handler; no other route needs the admin role; every state-changing route refuses a missing CSRF header, a foreign `Origin`, and `Sec-Fetch-Site: cross-site`; no error exposes stack traces or SQL | `pnpm test` (`route-inventory.integration.test.ts`) | Pass. A new unprotected route fails the test.                                                                                                                                                                                                                         |
| Metrics never carry ids, query strings, tokens, or cluster URLs in labels                                                                                                                                                                                                                                                                                      | `pnpm test` (`metrics.integration.test.ts`)         | Pass                                                                                                                                                                                                                                                                  |
| `/metrics` is never served through the web origin; security headers and strict CSP on the app; sign-in rate limit answers 429                                                                                                                                                                                                                                  | `pnpm test:e2e` (`security.spec.ts`)                | Pass                                                                                                                                                                                                                                                                  |
| Helm chart: hardened pods, no Secret created, production-only configuration, deny-by-default network policies, the api never reaches a cluster, unsafe values refused                                                                                                                                                                                          | `pnpm test:helm`                                    | 29 checks pass, kubeconform 38/38 valid                                                                                                                                                                                                                               |
| Dependencies                                                                                                                                                                                                                                                                                                                                                   | `pnpm audit --prod`                                 | No known vulnerabilities                                                                                                                                                                                                                                              |
| Dependencies, dev included                                                                                                                                                                                                                                                                                                                                     | `pnpm audit`                                        | 2 moderate (glob, minimatch) in Testcontainers' archiver, test only. `effect` (high, ReDoS, pulled in by the Prisma CLI in the migrate image) fixed with a pnpm override.                                                                                             |
| Images                                                                                                                                                                                                                                                                                                                                                         | `trivy image --severity HIGH,CRITICAL`              | api and migrate: 0. web: 20 fixable (musl, zlib, libxml2, ...) in the nginx base image, which lags Alpine; the web Dockerfile now runs `apk upgrade` at build time (see below).                                                                                       |
| Chart and Dockerfiles                                                                                                                                                                                                                                                                                                                                          | `trivy config`                                      | Dockerfiles: 0. Chart: KSV-0125 (images from an untrusted registry: depends on your registry, accepted) and KSV-0109/01010 (ConfigMap "secrets": false positives, the flagged keys are `TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION`, a version label, and numeric settings). |

The web image's `apk upgrade` could not be run in the validation sandbox (no access to the
Alpine mirrors there); it was validated with `ALPINE_UPGRADE=false`. Build it normally on a
machine with internet access and re-run `trivy image vulnfleet-web:dev`.

Update for 0.2.1 (2026-12-03): new Alpine advisories (OpenSSL, BusyBox) and a critical
`cross-spawn` advisory (CVE-2026-137199, in the Prisma CLI of the migrate image) made the
api and migrate images fail the CI scan. The api Dockerfile now runs `apk upgrade` at build
time like the web one (same `ALPINE_UPGRADE` switch), and a pnpm override raises
`cross-spawn` to 7.1.2.

Update for 0.5.0 (2026-12-07): emailed findings reports and SMTP settings are covered by
`pnpm test` (`email.integration.test.ts`, `mailer.test.ts`, `findings-report-template.test.ts`):
a cluster or namespace outside the sender's scope answers 404 and sends nothing; recipients
outside the allowed domains answer 422; the hourly limit answers 429; credentials are never
sent without TLS and certificates are always verified; link-local and metadata hosts are
refused; the SMTP password is never returned; SMTP errors answer 502 without details; every
value in the HTML body is escaped and links only point to `PUBLIC_URL`. Namespace exclusions
are covered by `namespace-exclusions.integration.test.ts` (admin only, out of every count,
list, and export). `pnpm test:helm`: 35 checks, including the api's SMTP egress policy.

## Load test

`pnpm test:load` seeds a synthetic fleet through the real collector (fake Kubernetes API),
then runs k6 (official image, through Docker) against the real api: half the virtual users
are platform admins, half see two whole clusters and one namespace in three others; each
opens a page (its API calls in parallel), reads for 1 to 3 seconds, and moves on; one more
user exports CSV. The default is a short smoke run; larger fleets are environment variables.

### Smoke (default): 2 clusters, 100,000 occurrences, 10 users, 20 s

All endpoints under the 500 ms p95 budget, 0 errors. Highest p95: findings search 423 ms,
cluster page 386 ms, vulnerabilities filtered 309 ms, overview 297 ms.

### One-off run: 20 clusters, 1 million occurrences, 30 days of history, 30 users

Found and fixed:

- **Bug:** the collector's snapshot transaction exceeded Prisma's 5 s timeout on large
  clusters and the sync failed. Sync transactions now allow 5 minutes.
- Unique-CVE counts: 7 s per overview (per-cluster counts) and up to 27 s at p95 for the
  trend. Now stored at sync time or counted with hashing (ADR 0013): trend p95 48 ms.
- Finding filters joined a million rows to three tables; now they run on findings alone.
- Throughput went from 7 to 18 requests a second.

Still above the 500 ms p95 budget at that size on this shared 4 vCPU machine: findings list
(1.6 s), findings search (1.9 s), vulnerabilities list (1.1 s), overview (0.8 s). Alone, one
request at a time, they take 60 to 400 ms; under load the CPU is saturated by k6, the api,
and PostgreSQL together. Options if a real fleet gets there: a dedicated database with more
cores, a trigram index for package search (`pg_trgm`, measured 2x faster), and summary tables
for the vulnerabilities list. The load test stays in the repository to measure them.

Reproduce: `LOAD_CLUSTERS=20 LOAD_VUS=30 LOAD_DURATION=60s pnpm test:load`.
`LOAD_DATABASE_URL` reuses a seeded database between runs. Results go to
`apps/api/test/load/results/` (not committed).

Update for 0.10.0 (2026-12-31): `pnpm audit` reports no known vulnerabilities, development
dependencies included. Two pnpm overrides fix transitive packages: `mysql2` (high, SQL
injection, pulled in by the Prisma CLI of the migrate image; Vulnfleet only talks to
PostgreSQL) and `minimatch` (moderate, development only). API tokens are covered by
`api-tokens.integration.test.ts` (stored as a hash, never listed, scope of the groups, expiry,
deletion, no writes, no System area) and by the route inventory, which lists every route open
to a token: a new one fails the test until it is reviewed. Scoped suppressions are covered by
`scoped-suppressions.integration.test.ts`.
