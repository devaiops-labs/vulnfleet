# 0024. Config audit reports from the Trivy Operator

- Status: accepted
- Date: 2026-12-18

## Context

Besides images, the Trivy Operator audits the Kubernetes resources themselves against its
built-in checks (privileged containers, missing resource limits, host paths, RBAC roles with
wildcards...). It writes a `ConfigAuditReport` per namespaced resource (workloads, Roles,
Services, NetworkPolicies...) and a `ClusterConfigAuditReport` per cluster-scoped resource
(ClusterRoles, Nodes...) in `aquasecurity.github.io/v1alpha1`. Each report lists every check
it ran (`checkID`, `title`, `description`, `category`, `severity`, `success`, `messages`,
`remediation`). People asked to see these misconfigurations across clusters, next to the
vulnerabilities, the SBOM, and the exposed secrets, with a report per project (namespace).

## Decision

- **Source**: `configauditreports` (namespaced) and `clusterconfigauditreports`
  (cluster-scoped; a missing CRD or an empty list is normal), read by the collector with the
  same `vulnfleet-reader` ServiceAccount, after the exposed secrets stage and with
  `SYNC_PAGE_SIZE`. The ClusterRole gains `get`/`list`/`watch` on both; it still has no
  access to Kubernetes Secrets or to the audited resources.
- **Only failed checks are stored.** A report keeps the number of passed checks (when the
  operator lists them) and one row per failed check. Identical failures in one report are
  stored once; messages are joined one per line and clipped; unknown severities are stored as
  `UNKNOWN`; at most 2,000 failed checks per report.
- **Storage**: `config_audit_reports` (one row per report: scope, resource kind, name, and
  namespace, workload key, scanner, counts by severity, failed and passed checks, content
  hash, superseded, excluded) and `config_audit_findings` (one row per failed check: check
  id, title, description, category, severity, messages, remediation). Cluster-scoped reports
  use the namespace `''`. An unchanged report (same content hash) only refreshes its row.
- **Same rules as the other reports**: latest report per workload
  ([ADR 0016](0016-latest-report-per-workload.md): a ReplicaSet of an older rollout is
  superseded), namespace exclusions ([ADR 0018](0018-namespace-exclusions.md); cluster-scoped
  resources are never excluded), sweep after a complete listing only, and the `AccessScope`
  of the caller on every read, total, filter option, export, and PDF
  ([ADR 0009](0009-access-scope.md)). Cluster-scoped resources are visible only with a
  whole-cluster grant.
- **Every severity is shown.** The counted severities and suppressions of the vulnerability
  settings ([ADR 0015](0015-vulnerability-settings.md)) are about CVEs, as for exposed
  secrets ([ADR 0023](0023-exposed-secrets.md)).
- **Independent of the vulnerability sync**: 403 or 404 on the namespaced list sets the
  cluster's config audit status to `UNAVAILABLE` with the reason; any other error sets
  `FAILED` and keeps the previous data; neither changes the sync status.
  `CONFIG_AUDIT_ENABLED` (Helm `config.configAudit.enabled`) turns the feature off: no
  listing, no area, and every route but `/config-audit/status` answers 404.
- **Interface** ([ADR 0021](0021-sbom-reports.md)): **Overview > Config Audit**
  (`/config-audit`: counters, split by severity, failed checks by resource kind, most
  affected namespaces, checks failed most, most affected resources, **Export PDF**), and the
  **Config Audit** group with **Misconfigurations** (`/config-audit/findings`: one row per
  failed check with what failed and how to fix it, filters, counters for the filters, CSV
  export) and **Resources** (`/config-audit/resources`: every audited resource, with or
  without failures).
- **PDF** ([ADR 0022](0022-pdf-reports.md)): the config audit of one namespace (cluster and
  namespace required), with the layout of the other reports: cover with the Branding logo and
  the namespace as the title, executive summary, resources, every failed check with its
  remediation, and how it is computed; no cluster name, no product name, no links.
  Cluster-scoped resources are not part of a namespace report.
- API under `/api/v1/config-audit`: `status`, `overview`, `filter-options`, `findings`,
  `findings/totals`, `findings/export.csv` (audited `config_audit.exported`), `resources`,
  `resources/:id`, and `report.pdf` (audited `report.downloaded`, target `config_audit`).
  Metric `vulnfleet_config_audit_syncs_total{cluster,status}`.

## Consequences

- Clusters must re-apply the reader RBAC; until then the area shows them as unavailable and
  the other report types keep working.
- Passed checks are counted, not listed: the portal answers "what is wrong", not a full
  compliance matrix. A compliance view (Trivy's `ClusterComplianceReport`) would be a
  separate report type.
- `resource.kind` is what the report says (often `ReplicaSet` rather than `Deployment`), as
  for vulnerabilities; no extra permission is requested to resolve owners.
