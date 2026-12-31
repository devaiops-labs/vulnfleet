# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.0] - 2026-12-31

Suppressions that apply only where a risk was accepted, read-only API tokens for automation, a
loading screen while single sign-on redirects, and Trivy Operator pages with an installation
guide. Registering a cluster now uses the namespace of the Trivy Operator.

### Added

- **Scoped suppressions** ([ADR 0025](docs/adr/0025-scoped-suppressions.md)): limit a
  suppression to a cluster, namespace, image (every tag or one), and package. Everything
  filled in must match; the vulnerability is counted everywhere else. The list shows where
  each one applies. Existing suppressions keep applying everywhere.
- **API tokens** ([ADR 0026](docs/adr/0026-api-tokens.md)) in **System > Settings > API
  tokens**: read-only access to the report areas, CSV, PDF, and SBOM downloads with
  `Authorization: Bearer vfl_...`. A token has an expiry date (366 days at most), reads every
  cluster or what its groups are granted, is stored as a hash, and is shown once. API:
  `/api/v1/admin/api-tokens`. Audited as `api_token.created` and `api_token.deleted`; exports
  made with a token carry its name.
- **Loading screen for single sign-on**: with automatic redirect on, a full page with the
  branding and "Redirecting to sign-in" stays until Keycloak opens, in place of the sign-in
  card. After 6 seconds it offers links to continue by hand.
- **Trivy Operator** group in the side menu, for every signed-in user: **About** (what Trivy
  and the Trivy Operator are, with diagrams) and **Installation** (Helm chart, values to copy
  and what each does, checks, upgrade, troubleshooting, and removal).

### Changed

- **Register cluster**: the setup commands use the `trivy-system` namespace by default instead
  of creating `vulnfleet-system`, stop without changing anything when the Trivy Operator is
  not installed, and warn when the access moves from another namespace. The form says that the
  operator must be there first and links to its installation.
- `deploy/cluster-rbac/vulnfleet-reader.yaml` uses `trivy-system` and no longer contains the
  Namespace, so deleting the file never deletes the Trivy Operator.
- The header and side menu no longer flash before the sign-in page.
- When the API cannot be reached, the portal says so without checking the session in a loop.
- `SECURITY.md`: the supported version is 0.10.x.
- Contact address of DevAIOps Labs (devaiopslabs@gmail.com) in the README, Code of Conduct,
  security policy, trademark policy, `package.json`, and chart metadata.
- README: the demo GIF shows 0.10.0.
- Dockerfiles: a rebuild with cached layers no longer starts a second dependency install.
- End-to-end tests: the sign-in limit is tested after the other specs, which share its
  allowance.

### Security

- Dependencies updated: NestJS 12.8, nodemailer 11, Vite 8.4.6, TanStack Query 5.109,
  pnpm 12.31, and development tools. `pnpm audit` reports nothing.
- Transitive `mysql2` (SQL injection; Prisma CLI, migrate image only) and `minimatch` (CPU use;
  development only) raised to fixed versions.

### Upgrade notes

- The migration only adds columns and tables. Clusters already registered need nothing: no new
  permissions.
- Running the new setup commands or manifest on a cluster set up in `vulnfleet-system` moves
  the access to `trivy-system`, and the token in use stops working. Paste the new token, or
  keep `vulnfleet-system` ([details](deploy/cluster-rbac/README.md)).

## [0.9.0] - 2026-12-18

Config audit from the Trivy Operator: the misconfigurations of the Kubernetes resources in
every cluster (privileged containers, missing limits, wide RBAC roles...), next to the
vulnerabilities, the SBOM, and the exposed secrets. A profile menu in the header, the release
in the side menu, and dependency and base image updates.

### Added

- **Config Audit area** ([ADR 0024](docs/adr/0024-config-audit-reports.md)), shown when the
  feature is on: **Overview > Config Audit** and the **Config Audit** group of the side menu
  open:
  - **Overview**: counters (failed checks, resources with failures out of those audited,
    share of resources passing every check, namespaces, clusters), the split by severity,
    failed checks by resource kind, the most affected namespaces, the checks failed most,
    and the most affected resources, for all clusters or one cluster and namespace, with
    **Export PDF**;
  - **Misconfigurations**: one row per failed check of one resource (severity, check,
    category, what failed, how to fix it, resource), with search, filters (cluster,
    namespace, severity, category, check, resource kind), sorting, counters for the filters,
    and **Export CSV**;
  - **Resources**: every audited resource with its failed and passed checks, by severity,
    filtered to those with failures or those passing every check.
- **PDF report** of the config audit of a namespace (**Config Audit overview > Export PDF**,
  cluster and namespace required): cover with the Branding logo and the namespace as the
  title, executive summary, resources, every failed check with its remediation, and how the
  report is computed. `GET /api/v1/config-audit/report.pdf`, audited as `report.downloaded`.
- Collector: reads `configauditreports` and `clusterconfigauditreports`
  (`aquasecurity.github.io`) after the exposed secret reports. Only failed checks are
  stored; passed checks are counted. The latest report per workload, namespace exclusions,
  the sweep, and the access scopes apply as for vulnerabilities; cluster-scoped resources
  (ClusterRoles, Nodes...) need a whole-cluster grant.
- Config audit status per cluster (`AVAILABLE`, `UNAVAILABLE`, `FAILED`) and per sync run;
  the area says which clusters have none and why.
- API: `/api/v1/config-audit/status`, `overview`, `filter-options`, `findings`,
  `findings/totals`, `findings/export.csv` (audited `config_audit.exported`), `resources`,
  `resources/:id`, and `report.pdf`, all within the caller's access scope. The audit log
  filter has **Config audit exports**.
- Test connection checks both config audit resources (a 403 is a warning, not a failure).
- Metric `vulnfleet_config_audit_syncs_total{cluster,status}`.
- Configuration: `CONFIG_AUDIT_ENABLED` (default `true`); Helm `config.configAudit.enabled`,
  validated by `values.schema.json` and checked by `pnpm test:helm`.
- **Profile menu** in the header: one button with the avatar and name opens the account
  menu with the name, email or username, access (Platform admin or User), sign-in method
  (Local account or Single sign-on), the theme (Light, Dark, or Auto, which follows the
  default theme of the installation), Change password (local accounts), and Sign out. It
  works with the keyboard (arrows, Home, End, Escape) and closes on a click outside.
- The **release** of the portal in the side menu, next to the collapse button.
- **Quality**: unit tests for the parser, integration tests (Testcontainers) for the sync and
  the API (scope, 404s, CSV, PDF), web tests for the area and the profile menu, and
  end-to-end and kind tests with the real CRDs.

### Changed

- RBAC for monitored clusters (`deploy/cluster-rbac/vulnfleet-reader.yaml` and the setup
  script in Clusters > Add): the `vulnfleet-reader` ClusterRole also gets `get`, `list`, and
  `watch` on `configauditreports` and `clusterconfigauditreports`. Still read-only, and no
  access to Kubernetes Secrets.
- Side menu: **Overview** lists Vulnerabilities, SBOM, Exposed Secrets, and Config Audit; the
  new **Config Audit** group sits between Exposed Secrets and System.
- The header no longer lists the name, badges, Sign out, and the theme button side by side;
  they are in the profile menu.
- A failure while reading config audit reports never fails the sync.
- `SECURITY.md`: the supported version is 0.9.x.
- README: the demo GIF shows 0.9.0 (config audit, the profile menu, and the release in the
  side menu); the Screenshots section and `docs/images/screenshots` are gone.

### Security

- Dependencies updated to their latest releases, among them NestJS 12.7, helmet 9 (Node 22+,
  stricter option validation; the defaults are unchanged), undici 8.14, jose 6.3, nodemailer
  10.6.7, `@kubernetes/client-node` 2.0.3, React Router 8.5.5, Vite 8.4.4, Playwright 1.66,
  testcontainers 12.2.3, and typescript-eslint 8.76. `pnpm audit` reports no known
  vulnerabilities (0.8.0 had 4 moderate and 1 low, in development tools).
- `prom-client` is replaced by `@prometheus-io/client`, its new name under the Prometheus
  project (`prom-client` is deprecated). The metrics and their names are unchanged.
- pnpm 12.30.1; base images `node:26.15.1-alpine3.24` (api, migrate, web build); PostgreSQL
  18.7 and Keycloak 26.8.3 in `docker-compose.yml`; `alpine/helm` 4.3.3 for `pnpm test:helm`.
  All pinned by digest.

### Upgrade notes

- New database migration (`20261218120000_v0_9_config_audit`), applied by the migration Job
  as usual. It only adds tables, columns, and an enum.
- **Re-apply the reader RBAC in every monitored cluster** to see their config audit
  (`kubectl apply -f deploy/cluster-rbac/vulnfleet-reader.yaml`, or the script in Clusters >
  Add). Until then those clusters show "config audit unavailable".
- The Trivy Operator runs its config audit scanner by default
  (`operator.configAuditScannerEnabled`); if it is off, the area stays empty for that
  cluster.
- To keep 0.8 behaviour, set `config.configAudit.enabled: false` (or
  `CONFIG_AUDIT_ENABLED=false`).

## [0.8.0] - 2026-12-14

Exposed secrets from the Trivy Operator: the credentials and keys found in the files of each
image, across clusters, next to the vulnerabilities and the SBOM, with every value masked
before it is stored.

### Added

- **Exposed Secrets area** ([ADR 0023](docs/adr/0023-exposed-secrets.md)), shown when the
  feature is on: **Overview > Exposed Secrets** and the **Exposed Secrets** group of the side
  menu open:
  - **Overview**: counters (exposed secrets, distinct rules, images with secrets, workloads
    without secrets out of those scanned, namespaces, clusters), the split by severity,
    secrets by category, the most affected namespaces, the rules matched most, and the most
    affected images, for all clusters or one cluster and namespace, with **Export PDF**;
  - **Findings**: one row per secret (severity, rule, category, file, the matching line
    **masked**, workload, image), with search, filters (cluster, namespace, severity,
    category, rule), sorting, counters for the filters, and **Export CSV**;
  - **Images**: the images with exposed secrets, by severity, rules, workloads, and last scan.
- **Exposed secrets** tab on the image page (`/images/:id?tab=secrets`).
- **PDF report** of the exposed secrets of a namespace (**Exposed Secrets overview > Export
  PDF**, cluster and namespace required): cover with the Branding logo and the namespace as
  the title, executive summary, images and workloads, every secret by image with the masked
  line, and how the report is computed. No cluster name, product name, or links.
  `GET /api/v1/secrets/report.pdf`, audited as `report.downloaded`.
- Collector: reads `exposedsecretreports` (`aquasecurity.github.io`) after the SBOM reports.
  **Secret values are masked before anything is written**: Trivy's mask is kept, a line
  without it keeps only what comes before the first `=` or `:`, and any remaining run of key
  material becomes `********`. The latest report per workload, namespace exclusions, the
  sweep, and the access scopes apply as for vulnerabilities.
- Exposed secret status per cluster (`AVAILABLE`, `UNAVAILABLE`, `FAILED`) and per sync run;
  the area says which clusters have none and why.
- API: `/api/v1/secrets/status`, `overview`, `filter-options`, `findings`, `findings/totals`,
  `findings/export.csv` (audited `secrets.exported`), `images`, `images/:id`, and
  `report.pdf`, all within the caller's access scope. The audit log filter has **Exposed
  secret exports**.
- Test connection checks `exposedsecretreports` (a 403 is a warning, not a failure).
- Metric `vulnfleet_secret_syncs_total{cluster,status}`.
- Configuration: `SECRETS_ENABLED` (default `true`); Helm `config.secrets.enabled`, validated
  by `values.schema.json` and checked by `pnpm test:helm`.
- **Quality**: unit tests for the parser and the masking, integration tests (Testcontainers)
  for the sync and the API (scope, 404s, CSV, PDF, and that no secret value reaches the
  database or any response), web tests, and end-to-end and kind tests with the real CRD.

### Changed

- RBAC for monitored clusters (`deploy/cluster-rbac/vulnfleet-reader.yaml` and the setup
  script in Clusters > Add): the `vulnfleet-reader` ClusterRole also gets `get`, `list`, and
  `watch` on `exposedsecretreports`. Still read-only, and no access to Kubernetes Secrets.
- Side menu: **Overview** lists Vulnerabilities, SBOM, and Exposed Secrets; the new
  **Exposed Secrets** group sits between SBOM and System.
- A failure while reading exposed secret reports never fails the sync.
- `SECURITY.md`: the supported version is 0.8.x.
- Release workflow: the "Attest build provenance" steps are gone (they failed every release
  with "No credentials found for registry ghcr.io"), and with them the `id-token` and
  `attestations` permissions. Images still carry an SBOM and BuildKit build provenance;
  `gh attestation verify` no longer applies to new releases.

### Fixed

- PDF reports: a long image reference (a registry host with a repository path and a tag) in
  the "Most affected images" bars ran into the next row; the row now grows with its label.
  Text that must stay on one line (cover, running header, tiles, legends) is cut with an
  ellipsis to its width.
- Group page: the Cluster and Namespace fields of a new grant are aligned again.

### Upgrade notes

- New database migration (`20261214120000_v0_8_exposed_secrets`), applied by the migration
  Job as usual. It only adds tables, columns, and an enum.
- **Re-apply the reader RBAC in every monitored cluster** to see their exposed secrets
  (`kubectl apply -f deploy/cluster-rbac/vulnfleet-reader.yaml`, or the script in Clusters >
  Add). Until then those clusters show "exposed secrets unavailable".
- The Trivy Operator scans for secrets by default (`operator.exposedSecretScannerEnabled`);
  if it is off, the area stays empty for that cluster.
- To keep 0.7 behaviour, set `config.secrets.enabled: false` (or `SECRETS_ENABLED=false`).

## [0.7.0] - 2026-12-13

SBOM reports from the Trivy Operator: which components, versions, and licenses run in each
image, across clusters, next to the vulnerabilities. PDF reports, and a side menu that
groups each report type.

### Added

- **SBOM area** ([ADR 0021](docs/adr/0021-sbom-reports.md)), shown when the feature is on:
  **Overview > SBOM** and the **SBOM** group of the side menu open:
  - **Overview**: counters (images with an SBOM, workloads, clusters, components, unique
    components, licenses, license coverage), components by type (one bar in parts, a fixed
    color per type), by ecosystem and by license, the most used components, and the largest
    images, for all clusters or one cluster and namespace, with **Export PDF**;
  - **Components**: one row per component, version, and image, with search, filters
    (cluster, namespace, type, license, with vulnerabilities), sorting, and **Export CSV**. The "CVE?" column links to the Findings of that image and package;
  - **Images**: one row per SBOM (components, workloads, clusters, scanner, scan date) with
    the **CycloneDX** download (`.cdx.json`).
- **Image page** (`/images/:id`) with the tabs **Vulnerabilities** and **SBOM**; the Images
  page links to it.
- Collector: reads `sbomreports` and `clustersbomreports` (`aquasecurity.github.io`) after
  the vulnerability reports, with its own page size (`SYNC_SBOM_PAGE_SIZE`, 10). Components
  are stored once per image digest; an unchanged SBOM is not rewritten. The latest report per
  workload, namespace exclusions, the sweep, and the access scopes apply as for
  vulnerabilities.
- SBOM status per cluster (`AVAILABLE`, `UNAVAILABLE`, `FAILED`) and per sync run (reports
  seen, written, deleted, error). The SBOM area shows which clusters have no SBOM and why
  (RBAC not re-applied, SBOM generation off, old operator).
- API: `/api/v1/sbom/status`, `overview`, `components`, `components/export.csv`, `images`,
  `images/:id`, and `images/:id/cyclonedx.json`, all within the caller's access scope.
  Exports and downloads are audited (`sbom.exported`, `sbom.downloaded`).
- Test connection checks the SBOM resources (a 403 there is a warning, not a failure).
- Metric `vulnfleet_sbom_syncs_total{cluster,status}`.
- **PDF reports** ([ADR 0022](docs/adr/0022-pdf-reports.md)), once a cluster and a namespace
  are selected. Each is a report about the project, the namespace: a cover with the **logo
  configured in Branding** (PNG or JPEG; otherwise the built-in mark), the namespace as the
  title, and the document facts; numbered chapters with bookmarks; the logo, the title, and
  the namespace on every page. The cluster and the product name are not printed.
  - **Findings > Export PDF**: the vulnerability report (executive summary with the totals,
    findings by severity, the most affected images and packages; the 50 most severe
    findings; how the report is counted). Email does not need to be configured.
    `GET /api/v1/findings/report.pdf`;
  - **SBOM overview > Export PDF**: the complete SBOM of the namespace (executive summary,
    licenses, images and workloads, every component of every image with its version, package
    URL, licenses, and known CVEs, and how the report is computed).
    `GET /api/v1/sbom/report.pdf`;
  - built by the api with PDFKit and the standard PDF fonts, within the caller's access
    scope, audited as `report.downloaded`. The audit log filter has **Reports (email and
    PDF)** and **SBOM exports and downloads**.
- The side menu collapses to icons with the arrow at its bottom; the choice is kept in the
  browser.
- Configuration: `SBOM_ENABLED` (default `true`) and `SYNC_SBOM_PAGE_SIZE` (1 to 100,
  default 10). Helm: `config.sbom.enabled` and `config.sync.sbomPageSize`, validated by
  `values.schema.json` and checked by `pnpm test:helm`.

### Changed

- **The menu is on the side**, always visible from 1024 px wide and a drawer behind a menu
  button below: **Overview** (Vulnerabilities, SBOM), **Vulnerabilities** (Findings,
  Vulnerabilities, Images), **SBOM** (Components, Images), and **System** (platform admins:
  Clusters, Users, Groups, Audit, and Settings).
  Each group expands in place when clicked, and the group of the current page starts
  expanded. The System screens no longer have a menu of their own. Addresses do not change.
- RBAC for monitored clusters (`deploy/cluster-rbac/vulnfleet-reader.yaml` and the setup
  script in Clusters > Add): the `vulnfleet-reader` ClusterRole also gets `get` and `list` on
  `sbomreports` and `clustersbomreports`. Still read-only, no Secrets.
- A failure while reading SBOM reports never fails the sync: vulnerabilities are stored and
  the cluster stays `OK`.
- `SECURITY.md`: the supported version is 0.7.x.
- New runtime dependency of the api: `pdfkit` (MIT) and its dependencies, all MIT.
- The SBOM CSV export and CycloneDX download are audited before the response ends.
- **Overview > Vulnerabilities** is titled **Vulnerabilities** (was "Fleet overview") and
  shows the tagline configured in **System > Settings > Branding** under the title (the
  default tagline when none is set, nothing when it is saved empty). The line "Counting ...
  vulnerabilities, without ... excluded namespaces. Change" is gone; the counted severities
  and exclusions are still in **System > Settings**.
- **The emailed findings report has the layout of the PDF**: the Branding logo (attached
  inline), "Vulnerability report" and the namespace as the title, the totals, findings by
  severity, the most affected images and packages, the note, and the most severe findings.
  Subject `Vulnerability report: <namespace> (<date>)`; the CSV is
  `vulnfleet-findings-<namespace>-<date>.csv`. The cluster name, the product name, and the
  "Open the full report" button were removed.
- The overview keeps the severity ledger below the total exposure until 1536 px wide, so it
  fits next to the side menu.
- README: new demo and screenshots (side menu, SBOM, PDF reports).

### Upgrade notes

- New database migration (`20261210120000_v0_7_sbom_reports`), applied by the migration Job
  as usual. It only adds tables and columns.
- **Re-apply the reader RBAC in every monitored cluster** to see their SBOMs
  (`kubectl apply -f deploy/cluster-rbac/vulnfleet-reader.yaml`, or the script in Clusters >
  Add). Until then those clusters show "SBOM unavailable" and vulnerabilities keep working.
- The Trivy Operator generates SBOM reports by default (`sbomGenerationEnabled`); if it is
  off, the SBOM area stays empty for that cluster.
- The first sync after the upgrade reads every SBOM report and takes longer; later syncs only
  rewrite what changed.
- To keep 0.6 behaviour, set `config.sbom.enabled: false` (or `SBOM_ENABLED=false`).

## [0.6.1] - 2026-12-09

### Fixed

- **Helm, bundled PostgreSQL: the migration Job waited forever on the first install.** Its
  init container ran `pg_isready` as UID 10001, which has no user name in the `postgres`
  image, so `pg_isready` answered "no attempt" without connecting, even with PostgreSQL ready.
  The init container now waits until the PostgreSQL StatefulSet is Ready
  (`kubectl rollout status`, image `registry.k8s.io/kubectl`, `postgresql.wait.image`), then
  the migrations run. It uses a new ServiceAccount `<release>-vulnfleet-migrate` whose Role
  can only read that StatefulSet; the token is mounted in the init container only
  ([ADR 0020](docs/adr/0020-bundled-postgresql.md)).
- The PostgreSQL probes pass the user and database to `pg_isready`, so they also work with a
  `postgresql.uid` that has no entry in the image's `/etc/passwd`.

### Added

- Helm: `networkPolicy.kubernetesApi` (peers and ports, 443 and 6443 by default) lets the
  migrate Job reach the Kubernetes API when network policies and the bundled PostgreSQL are
  both on. The install notes warn when it is empty.

### Upgrade notes

- With `postgresql.enabled` and `networkPolicy.enabled`, set
  `networkPolicy.kubernetesApi.to` to the API server addresses
  (`kubectl get endpoints kubernetes -n default`). Not needed for upgrades of a release whose
  PostgreSQL already runs, but needed for a new install.
- An install of 0.6.0 stuck on that Job: cancel it, delete the Job
  (`kubectl -n <namespace> delete job <release>-vulnfleet-migrate`), and run
  `helm upgrade --install` with 0.6.1. PostgreSQL already exists then, so the migrations run
  before the new pods (`pre-upgrade`).

## [0.6.0] - 2026-12-09

The Helm chart can run PostgreSQL for you, and the community and license files are
completed for a public project.

### Added

- **Bundled PostgreSQL in the Helm chart** (optional, off by default):
  `postgresql.enabled=true` runs one PostgreSQL (official `postgres:16` image by default) as
  a StatefulSet with an 8Gi persistent volume (kept on uninstall), a ClusterIP Service,
  `pg_isready` probes, requests and limits, and the chart's restricted security context
  (non-root UID 999, read-only root filesystem, no capabilities). `DATABASE_URL` of api,
  collector, and migrate is set to it automatically, with the password read from the existing
  Secret (`POSTGRES_PASSWORD` key of `secrets.existingSecret` by default), so the chart still
  creates no Secret and the password is in no manifest. Image, UID, user, database, Secret,
  port, persistence (size, StorageClass, existing claim, or `emptyDir`), shared memory,
  resources, and scheduling are configurable, and validated by `values.schema.json`. With
  network policies on, only api, collector, and migrate reach it
  ([ADR 0020](docs/adr/0020-bundled-postgresql.md)).
- `TRADEMARKS.md`: the Vulnfleet name and the DevAIOps Labs logo are not licensed by the
  Apache License 2.0 (section 6), and what forks may and may not do with them. Linked from the
  README and `NOTICE`.
- `pnpm test:helm` renders a third values file, `ci/postgresql-values.yaml`, and checks the
  bundled PostgreSQL (51 checks, kubeconform on the three files).

### Changed

- Helm: the chart annotation `vulnfleet.io/disclaimer` is now
  `devaiops-labs.github.io/disclaimer`, a prefix under a domain the project controls (the
  GitHub Pages domain of the `devaiops-labs` organization). Only chart metadata changes
  (`helm show chart`, Artifact Hub); nothing in the chart or the portal read the old key.
- `SECURITY.md`: the supported version is 0.6.x.

### Upgrade notes

- Nothing to do for existing installations: `postgresql.enabled` defaults to `false`, and the
  external database keeps working as before (`DATABASE_URL` from the Secret).
- If something of yours read the `vulnfleet.io/disclaimer` annotation of the chart, read
  `devaiops-labs.github.io/disclaimer` instead.
- Switching an existing release to the bundled PostgreSQL gives an empty database: dump the
  external one first and restore it into the new one, see
  [the chart README](deploy/helm/README.md#bundled-postgresql).

## [0.5.0] - 2026-12-07

Namespaces can be left out of the reports, outgoing email is configured in the portal, and
the findings of a namespace can be sent by email. The Helm chart is published as an OCI
artifact, with simpler defaults and Gateway API support.

### Added

- **Namespace exclusions**: a new **Namespaces** tab in System > Settings > Suppressions
  leaves a whole namespace out of every number, list, ranking, chart, filter, search, CSV
  export, and emailed report, in one cluster or in every cluster (including clusters
  registered later), with an optional description. Like severity levels and suppressions,
  the collector applies a change within one tick, reports keep being collected, and removing
  the exclusion brings the namespace back. Every change is audited
  ([ADR 0018](docs/adr/0018-namespace-exclusions.md)).
- **Email (SMTP) settings**: System > Settings > Email configures the mail server (host,
  port, STARTTLS, TLS, or none for a local relay), an optional user name and password, the
  sender, and optionally the domains reports may be sent to. **Send test message** tries the
  values before saving. The password is encrypted like cluster tokens and never returned;
  certificates are always verified ([ADR 0019](docs/adr/0019-email-reports.md)).
- **Findings reports by email**: on the Findings page, once a cluster and a namespace are
  selected, **Email report** sends the findings that match the filters to one address. The
  report is in the body of the message, styled like the Findings page: totals by severity and
  a table of the 50 most severe findings (Severity, Vulnerability, Package, Workload, Image),
  with a button to the full report in the portal. A plain-text version goes in the same
  message, and every finding goes in a CSV attachment (the export's columns). Reports only cover what the sender can see, are limited to 20,000 rows and 10 MB and
  to 20 per person and hour (`EMAIL_REPORT_MAX_ROWS`, `EMAIL_REPORT_MAX_BYTES`,
  `EMAIL_REPORTS_PER_HOUR`, also `config.emailReport` in the chart), and are audited with
  their recipient and filters.
- Helm: `networkPolicy.smtp` opens the api (only) to the SMTP server when the
  NetworkPolicies are on.
- The overview says how many namespaces are excluded, next to the suppressed
  vulnerabilities.
- **Helm chart published as OCI**: every release tag now also publishes the chart to
  `oci://ghcr.io/devaiops-labs/charts/vulnfleet`, with the chart `version` and `appVersion`
  set from the tag, and a build provenance attestation for the chart digest
  (`gh attestation verify oci://ghcr.io/devaiops-labs/charts/vulnfleet:<version> --owner devaiops-labs`).
  Install with `helm upgrade --install vulnfleet oci://ghcr.io/devaiops-labs/charts/vulnfleet --version <version>`;
  installing from a clone (`deploy/helm/vulnfleet`) keeps working.

- **Gateway API**: the chart can create an HTTPRoute (`httpRoute.enabled`, with
  `parentRefs`, `hostnames`, `annotations`, and `labels`) to the web Service, instead of or
  next to the Ingress. The host defaults to the one of `config.publicUrl`.

### Changed

- **Simpler Helm defaults**: the smallest values file is now the Secret, `config.publicUrl`,
  and an Ingress or HTTPRoute.
  - `imageRegistry` defaults to `ghcr.io/devaiops-labs`, and the image tags still default to
    the chart `appVersion`, so `helm install --version X` runs the images of release X.
    Digests and tags remain optional overrides.
  - `networkPolicy.enabled` defaults to `false`. Turn it on to keep the deny-by-default
    policies.
  - `web.trustedProxies` defaults to the private ranges (`10.0.0.0/8`, `172.16.0.0/12`,
    `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`), so the sign-in rate limit sees the
    client address behind the Ingress controller without configuration.
- Release workflow: the version check also requires the chart `version` in `Chart.yaml` to
  match the tag, and the chart is published only after all three images were.

### Fixed

- CI: the lint job failed on `scripts/helm-test.ts` (an unnecessary `String()` conversion
  flagged by `@typescript-eslint/no-unnecessary-type-conversion`), so the last commit of 0.4
  on `main` was red even though the chart and the images were fine.

### Upgrade notes

- **NetworkPolicies**: if you relied on the old default, set `networkPolicy.enabled: true`
  before upgrading, or the upgrade removes the policies.
- **Images without a registry prefix**: if you left `imageRegistry` empty to use local image
  names, set `imageRegistry: ''` explicitly.
- **Trusted proxies**: set `web.trustedProxies` to your controller's pod network (or `''`)
  if clients in private ranges reach the web pods directly and could forge
  `X-Forwarded-For`.
- **Database migration** `20261208120000_v0_5_namespace_exclusions_email` adds the
  `namespace_exclusions` and `email_settings` tables and `vulnerability_reports.excluded`.
  It runs in the migrate Job (Helm) or `pnpm db:migrate`, before the new api and collector
  start. Nothing is recomputed until an exclusion is added.
- **Email**: with the NetworkPolicies on, add your SMTP server to `networkPolicy.smtp.to`
  before enabling email in the portal.

## [0.4.0] - 2026-12-06

A redesigned overview, counters on the Vulnerabilities and Images pages, and a fix for the
screen that flickered without end when a session expired.

### Added

- **Vulnerabilities**: counters for the filters in use, shown as soon as the page opens:
  unique vulnerabilities, how many have a fix, their occurrences, and the split by severity
  (each vulnerability once, under its most severe rating, as in the list). They count every
  match, not just the page, and do not reload when the page or the sort changes.
- **Images**: counters for the filters in use: images, workloads, and the vulnerabilities
  those images carry (occurrences, unique vulnerabilities, fix available, and occurrences by
  severity).
- API: `GET /api/v1/vulnerabilities/totals` and `GET /api/v1/images/totals`, with the same
  filters as the lists (`clusterId`, `namespace`, `severity`, `fixable`, `q`), scoped by
  `AccessScope` like every other dashboard query.
- The sign-in page says "Your session has expired" when it was reached because a session
  ended.
- **Footer in the branding**: System > Settings > Branding can replace the footer text (one
  line of plain text, up to 200 characters) or hide the footer, with a live preview. The
  default stays the "not affiliated with Aqua Security" notice. Audited with the other
  branding changes; "Reset branding" brings the default back. `GET /api/v1/branding`
  returns `footerText` and `showFooter`; `PUT /api/v1/admin/branding` accepts them
  (optional, so 0.3 clients keep working).

### Changed

- **Overview** redesigned as a dashboard of panels:
  - **Total exposure**: occurrences as the headline figure, with the change over 7 and 30
    days (arrow, amount, and percentage; a fall is shown as good), a 30-day area chart, and a
    severity bar with each severity's share.
  - **Severity ledger**: occurrences, share, and 7-day change per counted severity, each
    linking to its findings.
  - **Key figures**: unique vulnerabilities and occurrences of the most severe counted
    severity, each with its 7-day change and a 30-day sparkline; fix coverage as a meter;
    the footprint (clusters, namespaces, workloads, images, and stale clusters).
  - **Most affected namespaces and images** as leaderboards with rank, a bar scaled to the
    leader, occurrences, and share of the total.
  - **Clusters**: occurrences and a share-of-exposure bar per cluster.
  - Comparisons are only shown when the history covers them ("7d: no history" otherwise).
- The overview no longer shows the **System status** card (readiness, version, database).
  `/health/ready` is unchanged for probes and monitoring.

### Fixed

- **Expired sessions**: when a session ended on the server (idle timeout, absolute lifetime,
  disabled user, single sign-on turned off), the screen flickered without end between the
  page and the sign-in page. The failed user check left the previous user in the cache next
  to the error: the page sent the browser to the sign-in page, which saw a user and sent it
  back. "Signed out" is now a value instead of an error, and any request answered with 401
  while signed in ends the session in the browser at once, so the sign-in page opens once,
  keeps the page to come back to, and (with automatic single sign-on) goes to the identity
  provider once.

## [0.3.0] - 2026-12-03

Single sign-on moves from environment variables to the portal, and signing in through
Keycloak no longer makes anyone a platform admin. Read the upgrade notes below. This release
also fixes the release pipeline: only `vulnfleet-web` was published to GHCR for 0.2.1, and
0.3.0 is the first release with all three images.

### Added

- **System > Settings > Single sign on**: platform admins configure single sign-on in the
  portal. The page lists the provider types this version supports (today **Keycloak
  (OpenID Connect)**), the addresses to register in the Keycloak client, and the issuer URL,
  client ID, client secret, and scopes.
  - **Test connection** checks the discovery document and the client ID and secret without
    saving. Enabling single sign-on runs the same test and refuses settings that fail it.
  - **Button text** of the Keycloak button on the sign-in page.
  - **Hide the local sign-in form and redirect to Keycloak automatically.** Local accounts
    still sign in at `/login?local=1`, linked from the sign-in page; the page does not
    redirect again after a failed single sign-on or a sign-out.
  - The client secret is encrypted with `TOKEN_ENCRYPTION_KEYS` and write-only: never shown
    again, returned by the API, logged, or audited.
  - Changes apply to every api replica at once, without a restart, and are audited
    (`sso.updated`, `sso.deleted`, `sso.imported`).
- API: `GET|PUT|DELETE /api/v1/admin/settings/sso` and `POST /api/v1/admin/settings/sso/test`
  (platform admins).
- CLI: `node dist/cli.js sso disable` turns single sign-on and its redirect off, for when
  the identity provider is unreachable or misconfigured.
- [ADR 0017](docs/adr/0017-sso-settings-in-the-portal.md).

### Changed

- `GET /api/v1/auth/config` returns `oidc: { buttonLabel, autoRedirect }` instead of
  `oidc: { displayName }`.
- Turning single sign-on off, removing it, or changing its issuer or client ends the single
  sign-on sessions.
- `LOCAL_LOGIN_ENABLED=false` turns local accounts off only once single sign-on is enabled;
  the api no longer refuses to start without a sign-in method.
- Helm: the api's egress to the identity provider is opened by `networkPolicy.oidc.to`
  alone, without `oidc.enabled`.
- `docker compose` no longer configures the development Keycloak through variables: set it
  up in the portal (values in the README). Its users `alice` and `bob` start without access.

### Deprecated

- `OIDC_ENABLED`, `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`,
  `OIDC_DISPLAY_NAME`, `OIDC_SCOPES`, and the Helm chart's `oidc.*` values: only read to
  import the 0.2 configuration once. They will be removed in a later release.

### Removed

- `BOOTSTRAP_ADMIN_SUBS` (and the chart's `oidc.bootstrapAdminSubs`): ignored, with a
  warning in the api log.

### Fixed

- **Release pipeline: arm64 images of api and migrate.** The `linux/arm64` build of
  `vulnfleet-api` and `vulnfleet-api-migrate` failed in the release workflow, so 0.2.1 was
  published to GHCR with `vulnfleet-web` only. Under QEMU emulation (arm64 built on an
  amd64 runner), `prisma generate` failed with "Expected double-quoted property name in
  JSON ... [Context: getDmmf]": the Prisma CLI's WebAssembly schema engine returns corrupted
  JSON when emulated. The api Dockerfile now compiles the code (`prisma generate` and `tsc`)
  in a stage that always runs on the build host's own platform; the output is plain
  JavaScript, identical for every platform. Dependencies are still installed for the target
  platform, and the amd64 image contents are unchanged.

### Security

- **New users have no access, whatever the sign-in method.** Up to 0.2.1,
  `BOOTSTRAP_ADMIN_SUBS` made single sign-on users platform admins at every sign-in, and
  `docker-compose.yml` set it by default to the development realm's `alice`: signing in
  through Keycloak gave admin rights, and every cluster, without any grant. Now a single
  sign-on user is created without any role or grant, signing in again only refreshes the
  name and email, and platform admins are the first local admin (CLI) and users promoted
  explicitly in System > Users.
- Issuer URLs pointing to link-local or cloud metadata addresses are refused.

### Upgrade notes

1. Run the migration as usual (Helm runs it in its Job; with compose, `migrate` runs on
   `docker compose up`). It creates `sso_settings` and **removes the platform admin role
   from single sign-on users who never received it explicitly** in System > Users (for
   example through `BOOTSTRAP_ADMIN_SUBS`), only when an enabled local platform admin
   remains. Each change is in the audit log as `user.updated` by `system`.
2. Make sure a local platform admin exists, and keep one:
   `node dist/cli.js users create --username admin --admin` in the api container. Then
   promote the people who should be admins in System > Users.
3. If you used the `OIDC_*` variables, the api imports them into System > Settings >
   Single sign on at its first start (log line and `sso.imported` audit event). Check the
   page, then remove the variables (and the chart's `oidc.*` values; keep the
   `OIDC_CLIENT_SECRET` key of the Secret until the import is done). Changes in the portal
   win from then on.
4. Helm: keep or set `networkPolicy.oidc.to` to your Keycloak address.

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

[Unreleased]: https://github.com/devaiops-labs/vulnfleet/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/devaiops-labs/vulnfleet/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/devaiops-labs/vulnfleet/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/devaiops-labs/vulnfleet/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/devaiops-labs/vulnfleet/releases/tag/v0.1.0
