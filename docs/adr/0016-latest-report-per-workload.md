# 0016. Only the latest report of each workload and container is counted

- Status: accepted
- Date: 2026-12-01

## Context

Checking what 0.1.0 showed against the Trivy Operator's reports found three things:

1. **Older revisions were counted.** The operator names a report after the resource it
   scanned. For a Deployment that is the ReplicaSet (`replicaset-<deployment>-<hash>-<container>`).
   After a rollout, the operator scans the new ReplicaSet under a new report name; with
   `scanOnlyCurrentRevisions` (the default) it does not rescan the old one, but the old
   report stays until its TTL expires (`scannerReportTTL`, 24 h by default; never when the
   TTL is disabled) or the ReplicaSet is deleted (Kubernetes keeps `revisionHistoryLimit`,
   10 by default). Vulnfleet stored every report it listed, so a workload with recent
   rollouts counted its vulnerabilities once per revision, including images no longer
   deployed. CronJobs behave the same way with their Jobs (`<cronjob>-<schedule>`).
2. **Repeated entries were counted twice.** A report can list the same vulnerability for
   the same package, version, and location more than once.
3. **Nothing else was stale.** Each sync is a full listing; reports that disappeared are
   removed after a complete listing (docs/adr/0007), and a report's content hash includes
   its `updateTimestamp`, so a rescan always replaces the stored findings.

Resolving the owning Deployment would need permissions on ReplicaSets, which the read-only
ClusterRole does not have (CLAUDE.md: no extra permissions without approval).

## Decision

- Each report gets a `workloadKey`: for a `ReplicaSet` whose name ends in a
  pod-template-hash (`-` and 5 to 10 characters of `bcdfghjklmnpqrstvwxz2456789`, the
  alphabet Kubernetes uses), the name without it; for a `Job` ending in `-` and 8 or more
  digits (CronJob schedule), the name without it; otherwise the resource name.
- After each listing, and whenever the policy is applied (docs/adr/0015), reports of a
  cluster are ranked per namespace, resource kind, `workloadKey`, and container by the
  operator's `updateTimestamp` (then first seen, then name). All but the newest are marked
  `superseded`: their findings are not counted and every report read excludes them.
- Superseded reports are still stored and still swept when they disappear. When the newer
  report disappears, the older one becomes current again at the next sync.
- Identical entries in one report (same id, package, installed and fixed version, target,
  path, and purl) are stored once. The same vulnerability in two locations stays two
  occurrences.

## Consequences

- Numbers match what is deployed: one current report per workload and container.
- With `scanOnlyCurrentRevisions: false`, the operator rescans every revision and the
  newest scan wins, which can be an older ReplicaSet. Keep the operator's default.
- A Deployment whose own name ends in something that looks like a hash, next to a
  Deployment with the shorter name, would be grouped with it. Real pod-template-hashes are
  always added by Kubernetes, so this needs an unusual naming scheme.
- No new permission in monitored clusters.

## Update (0.7.0)

SBOM reports ([ADR 0021](0021-sbom-reports.md)) follow the same rule: the newest SBOM
report per workload and container is current, older revisions are kept as superseded and
left out of the SBOM area.
