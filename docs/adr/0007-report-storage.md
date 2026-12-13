# 0007. Report storage and removal

- Status: accepted
- Date: 2026-11-28

## Context

Each sync lists every report of a cluster. Reports are large, most do not change between
syncs, and reports can disappear (rollouts, operator TTL). Stored data must never be lost
because of a failed or partial listing.

## Decision

- A report is identified by `(clusterId, namespace, name)`. Cluster-scoped reports
  (`clustervulnerabilityreports`) are stored with `namespace = ''` instead of NULL, so the
  unique constraint and every query stay simple. A CHECK constraint ties `scope` to the
  namespace (`CLUSTER` if and only if `''`).
- Every report stores a `contentHash` of its normalized content. A report whose hash did
  not change is only marked as seen; it is not rewritten.
- Mark and sweep: each report seen in a run gets `lastSeenSyncRunId = run`. Only after a
  complete and successful listing of every resource are reports of that cluster with an
  older run id deleted. Any error, 401, 403, timeout, or interrupted pagination marks the run
  `FAILED` and deletes nothing. An invalid item without a usable identity also prevents the
  sweep, because it could be a stored report.
- Findings are replaced per report in the same transaction as the report upsert, and carry
  `clusterId` and `namespace` (denormalized) for the dashboard queries of Phase 2.
- The vulnerability catalog (`vulnerabilities`) is shared by all clusters and upserted in
  sorted batches to avoid deadlocks between concurrent syncs.
- After each successful run, the daily snapshot for the cluster is recomputed: counts per
  namespace and the set of unique CVE ids per namespace.

## Consequences

- Rewriting is proportional to what changed, not to the size of the cluster.
- A cluster that stops responding keeps its last known data, shown as stale in the UI.

## Update (0.7.0)

SBOM reports are stored by image, not by report ([ADR 0021](0021-sbom-reports.md)): one
gzipped CycloneDX document and its components per image digest, shared by every report of
that image, rewritten only when the hash of the BOM changes.
