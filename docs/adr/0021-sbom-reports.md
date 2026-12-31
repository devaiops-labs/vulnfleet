# 0021. SBOM reports from the Trivy Operator

- Status: accepted
- Date: 2026-12-10

## Context

The Trivy Operator can generate a software bill of materials for every image it scans
(`SbomReport`, namespaced, and `ClusterSbomReport` for control plane and node components),
in CycloneDX. People asked to answer "where do we run library X, version Y?" and "which
licenses ship in our images?" across clusters, and to download the SBOM of an image, without
reaching each cluster. A report holds thousands of components, and the same image runs in
many workloads and clusters, so storing one copy per report would multiply the database by
the number of replicas of each image.

## Decision

- **Source**: `sbomreports.aquasecurity.github.io` (required for the area) and
  `clustersbomreports.aquasecurity.github.io` (optional), read by the collector with the same
  `vulnfleet-reader` ServiceAccount. The ClusterRole gains `get`/`list` on both. Only
  CycloneDX is read and served; SPDX is not converted.
- **Storage by image**: `image_sboms` holds one SBOM per image key (digest, or
  `ref:<registry>/<repository>:<tag>` without a digest) with the CycloneDX document gzipped
  (for the download) and its components in `sbom_components` (type, name, group, version,
  purl, ecosystem from the purl, licenses). `sbom_reports` keeps one row per report in a
  cluster (workload, container, image, content hash, superseded, excluded) pointing to the
  shared SBOM. Two workloads with the same image store the components once.
- **Change detection**: a hash of the BOM without `serialNumber` and timestamps
  (`specVersion`, `metadata.component`, `components`, `dependencies`). Components are only
  rewritten when it changes; an unchanged report only refreshes its row. Identical
  components in one report are stored once; at most 50,000 components per report.
- **Same rules as vulnerability reports**: latest report per workload and container
  ([ADR 0016](0016-latest-report-per-workload.md)), namespace exclusions
  ([ADR 0018](0018-namespace-exclusions.md)), sweep of reports that disappeared, and the
  `AccessScope` of the caller on every read ([ADR 0009](0009-access-scope.md)). An SBOM
  that no report uses any more is deleted after the sweep, under an advisory lock shared by
  all collectors.
- **Independent of the vulnerability sync**: the SBOM step runs after the vulnerability
  reports, with its own page size (`SYNC_SBOM_PAGE_SIZE`, 10) because SBOM reports are much
  larger. It never fails the run: 403 or 404 on `sbomreports` sets the cluster's SBOM status
  to `UNAVAILABLE` with the reason (RBAC not re-applied, SBOM generation off, or an old
  operator); any other error sets `FAILED` and keeps the previous data. `SBOM_ENABLED`
  (Helm `config.sbom.enabled`) turns the whole feature off: no listing, no area, and the
  API answers 404.
- **Interface**: the menu moves to the side, always visible (a drawer on small screens):
  **Overview** (one overview per report type: Vulnerabilities at `/`, SBOM at `/sbom`),
  then one group per report type, **Vulnerabilities** (Findings, Vulnerabilities, Images)
  and **SBOM** (Components, Images), then **System** (platform admins), whose screens were
  in a menu of their own. A group expands in place when clicked, and the group of the
  current page starts expanded. A future report type (Config, Audit...) adds its overview
  to Overview and a group of its own, so the top bar no longer has to fit them. SBOM has an
  Overview (totals, components by type and license, most used components), Components (one
  row per component, version, and image, with filters and CSV export) and Images (one row
  per SBOM, with CycloneDX download). The image page has two tabs, Vulnerabilities and SBOM.
- **Vulnerabilities of a component** ("CVE?" column): the findings visible to the caller in
  the same image whose package name and installed version match the component (also
  `group:name`, `group/name`, and an RPM version without epoch). The link opens Findings
  filtered by image and package. It is a match by name and version, not by purl.
- Downloads and exports are audited (`sbom.downloaded`, `sbom.exported`); the export keeps
  the CSV formula neutralization and `EXPORT_MAX_ROWS`.

## Update (0.7.0, before release)

- The side menu collapses to icons with the arrow at its bottom (remembered in the browser);
  a group icon expands it again with that group open.
- The SBOM overview gained counters with icons (clusters, license coverage), components by
  type as one bar split into parts with fixed colors per type, components by ecosystem, and
  the largest images, plus a namespace filter and **Export PDF**: the complete SBOM of the
  selected namespace (every image, workload, license, and component), enabled once a cluster
  and a namespace are selected ([ADR 0022](0022-pdf-reports.md)).

## Consequences

- Clusters must re-apply the reader RBAC to get SBOMs; until then the area shows them as
  unavailable and vulnerabilities keep working.
- The first sync after the upgrade reads every SBOM report and is slower; later syncs only
  rewrite what changed.
- The database grows with the number of distinct images, not with the number of workloads.
- The CVE match can miss a vulnerability whose package name differs between the SBOM and the
  vulnerability report, or match the same name in another ecosystem of the same image.
- **Quality**: unit tests for the parser, integration tests (Testcontainers) for the sync and
  the API, web tests, end-to-end and kind tests with the real CRDs.

## Update (0.8.0)

Exposed secrets ([ADR 0023](0023-exposed-secrets.md)) follow this layout: **Overview >
Exposed Secrets** and an **Exposed Secrets** group (Findings, Images) between SBOM and
System, and a third tab on the image page.

## Update (0.9.0)

Config audit ([ADR 0024](0024-config-audit-reports.md)) follows this layout too: **Overview >
Config Audit** and a **Config Audit** group (Misconfigurations, Resources) between Exposed
Secrets and System. Config audit is about Kubernetes resources, not images, so the image page
gets no tab for it. The bottom of the side menu shows the release next to the collapse arrow.

## Update (0.10.0)

A **Trivy Operator** group (About, Installation) sits between Config Audit and System. It is
documentation, visible to every signed-in user, and has no overview because it shows no report
data.
