# 0018. Namespaces excluded from the reports

- Status: accepted
- Date: 2026-12-07
- Amends: [ADR 0015](0015-vulnerability-settings.md)

## Context

Suppressions (ADR 0015) leave one vulnerability out everywhere. Teams also asked to leave
whole namespaces out: platform components patched by a provider (`kube-system`, the
Ingress controller, the monitoring stack), test or sandbox namespaces, and the Trivy
Operator itself. Their findings are real, but nobody reading the portal can act on them,
and they crowd the numbers that matter. The same namespace name can mean different things
in different clusters, while some (`kube-system`) should be excluded everywhere.

## Decision

- **Table `namespace_exclusions`**: a namespace name (validated like a Kubernetes namespace,
  lower-cased), an optional cluster (`null`: every cluster, including clusters registered
  later), and an optional description. Unique per cluster and namespace, `NULLS NOT
DISTINCT`, so a fleet-wide entry cannot be repeated. Deleting a cluster deletes its
  exclusions. Platform admins manage them on the **Namespaces** tab of System > Settings >
  Suppressions (`/api/v1/admin/namespace-exclusions`); every change is audited.
- **Applied like the other settings, by the collector.** The policy (ADR 0015) also holds the
  exclusions and its fingerprint covers them (the fingerprint without exclusions is the one of
  0.4, so an upgrade recomputes nothing). When applying the policy, the collector marks the
  reports of excluded namespaces (`vulnerability_reports.excluded`), their findings are not
  `counted`, the report counts drop to zero, and today's snapshots are rebuilt. A report
  written by a sync is marked at once. Cluster-scoped reports have no namespace and are never
  excluded.
- **Every read leaves them out** through `visible()`: `NOT r.excluded` next to
  `NOT r.superseded`, and `f.counted` for findings. Lists, totals, rankings, trends, filter
  options, searches, the CSV export, and emailed reports all follow. A user whose grants only
  cover excluded namespaces sees nothing.
- **Nothing is deleted.** Reports keep being collected and stored; removing an exclusion
  brings the namespace back within one collector tick.

## Consequences

- Trend points of earlier days keep the counts recorded that day, so the day an exclusion is
  added shows as a drop, like a suppression.
- An excluded namespace disappears from the filter options; the exclusion form suggests the
  namespaces that still have reports and accepts any name, even one without reports yet.
- Narrower scopes (an image, a package, a workload) remain future work.

## Update (0.7.0)

Excluded namespaces also hide their SBOM reports ([ADR 0021](0021-sbom-reports.md)); the
SBOM of an image stays visible while a workload outside the excluded namespaces uses it.
