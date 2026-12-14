# 0023. Exposed secrets from the Trivy Operator

- Status: accepted
- Date: 2026-12-14

## Context

The Trivy Operator scans the files of every image it scans for plaintext secrets (cloud
access keys, tokens, private keys, passwords) and writes an `ExposedSecretReport` per
workload container (`exposedsecretreports.aquasecurity.github.io`, namespaced only; there is
no cluster-scoped kind). People asked to see them across clusters next to the vulnerabilities
and the SBOM, with the same screens and a report per project (namespace). Unlike the other
reports, these hold data that must never spread: a leaked credential copied into a database,
a CSV, a PDF, a log line, or an email is a second leak.

## Decision

- **Source**: `exposedsecretreports.aquasecurity.github.io`, read by the collector with the
  same `vulnfleet-reader` ServiceAccount, after the SBOM stage and with `SYNC_PAGE_SIZE`. The
  ClusterRole gains `get`/`list`/`watch` on it; it still has no access to Kubernetes Secrets.
- **Values never leave the collector.** Trivy reports each finding with `ruleID`, `title`,
  `category`, `severity`, `target` (the file), and `match` (the line, with the secret replaced
  by asterisks). The collector stores the line only after `maskSecretMatch()`:
  - a line without Trivy's mask (an old or misconfigured scanner) keeps only what comes
    before the first `=` or `:`, or nothing;
  - then every run of 16 or more letters, digits, `+/=_-` that mixes letters and digits
    becomes `********`, in case a mask left part of a value visible;
  - control characters become spaces, and the line is at most 512 characters.
    Duplicates in one report are detected on the raw line in memory, which is then dropped.
    Validation errors are logged with the path and the rule only, never a value. The audit
    service redacts any detail key that names a secret, so audit details say `findings`.
- **Storage**: `secret_reports` (one row per report: workload, container, image, scanner,
  counts by severity, content hash, superseded, excluded) and `secret_findings` (one row per
  secret: rule, title, category, severity, file, masked line). Images are the shared `images`
  rows of the vulnerability area, so `/images/:id` shows all three report types. An unchanged
  report (same content hash) only refreshes its row. At most 10,000 secrets per report.
- **Same rules as the other reports**: latest report per workload and container
  ([ADR 0016](0016-latest-report-per-workload.md)), namespace exclusions
  ([ADR 0018](0018-namespace-exclusions.md)), sweep after a complete listing only, and the
  `AccessScope` of the caller on every read, total, filter option, export, and PDF
  ([ADR 0009](0009-access-scope.md)).
- **Every severity is shown.** The counted severities and CVE suppressions of the
  vulnerability settings ([ADR 0015](0015-vulnerability-settings.md)) are about CVEs; secrets
  are few and each one is worth a look, so the Exposed Secrets area shows Critical, High,
  Medium, and Low (Unknown when a report used another value).
- **Independent of the vulnerability sync**: 403 or 404 sets the cluster's secret status to
  `UNAVAILABLE` with the reason; any other error sets `FAILED` and keeps the previous data;
  neither changes the sync status. `SECRETS_ENABLED` (Helm `config.secrets.enabled`) turns
  the feature off: no listing, no area, and every route but `/secrets/status` answers 404.
- **Interface** ([ADR 0021](0021-sbom-reports.md)): **Overview > Exposed Secrets** (`/secrets`:
  counters, split by severity, categories, most affected namespaces, rules matched most, most
  affected images, **Export PDF**), and the **Exposed Secrets** group with **Findings**
  (`/secrets/findings`: one row per secret with the masked line, filters, counters for the
  filters, CSV export) and **Images** (`/secrets/images`). The image page gains an **Exposed
  secrets** tab (`?tab=secrets`).
- **PDF, no email.** The PDF ([ADR 0022](0022-pdf-reports.md)) is the report of one namespace
  (cluster and namespace required), with the same layout as the others: cover with the
  Branding logo and the namespace as the title, executive summary, images and workloads, every
  secret by image (masked), and how it is computed; no cluster name, no product name, no
  links. Exposed secrets are not emailed: even masked, a list of where credentials leaked
  should not travel by email.
- API under `/api/v1/secrets`: `status`, `overview`, `filter-options`, `findings`,
  `findings/totals`, `findings/export.csv` (audited `secrets.exported`), `images`,
  `images/:id`, and `report.pdf` (audited `report.downloaded`, target `secrets`). Metric
  `vulnfleet_secret_syncs_total{cluster,status}`.

## Consequences

- Clusters must re-apply the reader RBAC; until then the area shows them as unavailable and
  vulnerabilities and SBOMs keep working.
- The masked line can hide more than the secret (a long identifier next to it); that is the
  accepted price of never storing a value.
- The only text a scanner without masking could leave visible is what precedes the first
  `=` or `:` of the line, and even there runs of 16 or more mixed letters and digits are
  masked. Trivy itself always masks the value.
- People see which files of which images hold credentials; the access scope limits that to
  the namespaces they already see. Rotating the credential is still the fix.
