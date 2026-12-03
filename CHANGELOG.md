# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-03

Security release: the container images of 0.2.0 failed the Trivy scan in CI. No change to
the application's behavior, the database, the Helm values, or the environment variables.
From this release on, the images are also published to the GitHub Container Registry.

### Added

- **Prebuilt images on GHCR**: pushing a version tag publishes `vulnfleet-api`,
  `vulnfleet-api-migrate`, and `vulnfleet-web` to `ghcr.io/devaiops-labs` for
  `linux/amd64` and `linux/arm64`, tagged `0.2.1`, `0.2`, and `latest`, with an SBOM and
  build provenance. Nothing is published unless the Trivy scan of all three images passes.
  See [RELEASING.md](RELEASING.md).
- An animated tour of the portal at the top of the README; the screenshots show the current
  layout, including the System area.

### Security

- **api and migrate images**: the Node.js base image is now `node:26.14.0-alpine3.24`, and
  the images apply Alpine security updates at build time (`apk upgrade`), like the web
  image already did. This fixes OpenSSL CVE-2026-124709 and CVE-2026-107494 (`libcrypto3`,
  `libssl3`) and BusyBox CVE-2026-140044 (`busybox`, `ssl_client`). `ALPINE_UPGRADE=false`
  skips the step for builds without access to the Alpine mirrors.
- **migrate image**: `cross-spawn` 7.0.6 (CVE-2026-137199, critical), pulled in by the
  Prisma CLI through `foreground-child`, is raised to 7.1.2 with a pnpm override.

### Fixed

- The cluster setup script used `base64 --decode`, which BusyBox (Alpine) does not accept;
  it now uses `base64 -d`, which GNU, BusyBox, and macOS all accept.

### Upgrade notes

- Rebuild and redeploy the three images, or switch to the published ones
  (`imageRegistry: ghcr.io/devaiops-labs`). No migration and no configuration change.

## [0.2.0] - 2026-12-01

### Added

- **System area**: one **System** entry in the main menu, for platform admins, with a side
  menu for Clusters, Users, Groups, Audit, and Settings.
- **Settings > Severity levels**: choose which severities are counted across the portal.
  Critical and High by default. Totals, lists, rankings, charts, searches, filters, and CSV
  exports show only counted severities.
- **Settings > Suppressions**: leave a vulnerability (CVE, GHSA, ...) out of every number
  until a required expiry date, with an optional description. Expired suppressions are
  counted again automatically, stay listed, and can be renewed. Changes are audited
  (`settings.updated`, `suppression.created`, `suppression.updated`, `suppression.deleted`).
- **Setup commands for registering a cluster**: **Show setup commands** on the Register
  cluster form opens a ready-to-copy shell script, filled from the kube context and
  namespace typed in the form. It is POSIX `sh` (runs with sh, dash, bash, or zsh), and the
  code block uses the opposite theme of the page, like a terminal. It runs `kubectl config use-context`, creates the namespace if it does
  not exist, applies the ServiceAccount, ClusterRole, ClusterRoleBinding, and token Secret
  of `deploy/cluster-rbac`, checks the permissions, and prints the API server URL, CA
  certificate, and token for the form, without writing files.
- **Overview per cluster**: a **Cluster** picker on the overview narrows totals, the
  severity breakdown, trends, and the most affected namespaces and images to one cluster
  (`?clusterId=` in the URL). The API takes the same parameter:
  `GET /api/v1/overview?clusterId={id}`, within the caller's grants (404 for a cluster
  outside them).
- The overview says what is counted ("Counting Critical and High vulnerabilities, without 2
  suppressed vulnerabilities").
- API: `GET /api/v1/settings/vulnerabilities`, `GET|PUT /api/v1/admin/settings/vulnerabilities`,
  and `GET|POST /api/v1/admin/suppressions`, `PATCH|DELETE /api/v1/admin/suppressions/{id}`.
- ADRs [0015](docs/adr/0015-vulnerability-settings.md) and
  [0016](docs/adr/0016-latest-report-per-workload.md).

### Changed

- **Branding** moved to **System > Settings > Branding**.
- Admin screens moved from `/admin/...` to `/system/...`; old addresses redirect.
- The collector applies the vulnerability settings to the stored data (counted findings,
  report counts, today's snapshot) after every sync and within one tick of any change or
  expiry, without contacting the clusters.
- `vulnfleet_cluster_reports` and `vulnfleet_cluster_findings`, and the report and finding
  counts on the Clusters screen, count current reports and counted findings only.

### Fixed

- **Older Deployment revisions were counted.** The Trivy Operator keeps the report of a
  previous ReplicaSet until its TTL expires or the ReplicaSet is deleted, so workloads with
  recent rollouts were counted once per revision, including images no longer deployed. Only
  the newest report of each workload and container is counted now (ReplicaSets of one
  Deployment and Jobs of one CronJob are grouped by their generated name suffix).
- A vulnerability listed twice in a report with the same package, version, and location is
  counted once.

### Upgrade notes

- The migration `20261201120000_v0_2_vulnerability_settings` runs with the chart's hook as
  usual. The first collector tick after the upgrade recomputes every cluster's data, one
  cluster at a time; until then the numbers are those of 0.1.0.
- Only **Critical and High** are counted after the upgrade. Add Medium, Low, or Unknown in
  **System > Settings > Severity levels** to keep the 0.1.0 behavior.
- Trend points recorded before the upgrade count every severity, so trends show a step on
  the upgrade day.
- No change to the cluster RBAC, the Helm values, or the environment variables.

## [0.1.0] - 2026-11-29

First public release.

### Added

- **Collection**: read-only RBAC manifest for monitored clusters; cluster registration with
  encrypted ServiceAccount tokens (AES-256-GCM, key rotation); a collector that lists
  `VulnerabilityReport` and `ClusterVulnerabilityReport` resources page by page and stores a
  consistent snapshot per cluster, with retries, locking, and connection tests.
- **Dashboard**: fleet overview, cluster and namespace drill-down, findings, vulnerabilities,
  and images, with filters in the URL, CVE and package search, 7/30/90-day trends, package
  ecosystems and versions, image OS and end-of-life flag, and CSV export.
- **Sign-in**: local accounts (Argon2id, lockout, forced password change), optional OpenID
  Connect single sign-on (backend-for-frontend, back-channel logout), server-side sessions,
  and a CLI to create and reset admins.
- **Permissions**: groups with whole-cluster and namespace grants, enforced on every query,
  total, trend, and export; user access view; audit log of sign-ins, changes, and exports.
- **Branding**: product name, tagline, sign-in message, accent color, default theme, logos,
  and favicon, editable by platform admins.
- **Operations**: Helm chart with a migration hook, Ingress, PDB, HPA, deny-by-default
  NetworkPolicies, optional ServiceMonitor and PrometheusRule; Prometheus metrics on the api
  and collector; health probes; hardened non-root container images.
- **Quality**: unit, integration (Testcontainers), end-to-end (Playwright), Helm, kind, and
  load tests; route inventory test for authentication, authorization, and CSRF.

[Unreleased]: https://github.com/devaiops-labs/vulnfleet/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/devaiops-labs/vulnfleet/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/devaiops-labs/vulnfleet/releases/tag/v0.1.0
