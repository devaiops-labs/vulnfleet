# 0013. Prometheus metrics, and unique-CVE counts precomputed at sync time

- Status: accepted
- Date: 2026-11-29

## Context

Production needs to know whether each cluster syncs and how the API behaves, without
exposing anything to browsers. The Phase 5 load test (about 1 million occurrences, 20
clusters, 30 days of history) also showed that unique-CVE counts, which cannot be summed
across namespaces, dominated the dashboard: 7 s for per-cluster counts on the overview,
up to 27 s at p95 for the unique-CVE trend under load.

## Decision

Metrics:

- `@prometheus-io/client` (formerly `prom-client`), one registry per process, `/metrics` on the api port (3000) and the
  collector port (3001), on by default (`METRICS_ENABLED`). The web's nginx answers 404 for
  `/metrics`, so it never leaves the cluster through the Ingress; the NetworkPolicy only lets
  the Prometheus namespace scrape it.
- HTTP: `vulnfleet_http_requests_total` and `vulnfleet_http_request_duration_seconds` by
  method, route template (never the URL: no ids, no query strings), and status.
- Sync: `vulnfleet_sync_runs_total`, `vulnfleet_sync_duration_seconds`,
  `vulnfleet_sync_invalid_reports_total` by cluster name and status.
- Cluster state read from the database at scrape time, so it survives restarts and is the
  same on every collector replica: `vulnfleet_cluster_up`,
  `vulnfleet_cluster_last_success_timestamp_seconds`, `vulnfleet_cluster_reports`,
  `vulnfleet_cluster_findings`, `vulnfleet_cluster_enabled`, `vulnfleet_clusters`.
- Labels never carry tokens, URLs, or user data (tested).

Unique-CVE counts:

- At the end of each sync, in the snapshot transaction, the collector stores the unique
  count of the cluster (`daily_cluster_stats`) and of the whole fleet
  (`daily_fleet_stats`, serialized with a transaction-level advisory lock so the last writer
  sees every committed cluster).
- They are read only when they are exactly what the caller may see: fleet counts for
  platform admins without filters, cluster counts for callers who see the whole cluster.
  Partial scopes (namespace grants) are still counted live, within the scope, so
  `AccessScope` stays the only gate.
- Deleting a cluster drops the fleet counts; days without one are counted live until the
  collector's hourly maintenance rebuilds them.
- Live unique counts use `COUNT(*)` over `SELECT DISTINCT` (hash) instead of
  `COUNT(DISTINCT)` (sort per group); the overall count probes the CVE catalog with
  `EXISTS`.
- Unique-CVE trend points are cached in each api replica for two minutes, keyed by the
  effective scope and filters (never by user), so a changed grant is a different key.

Other findings of the load test, fixed: finding filters no longer join reports, images, and
the catalog (image and text filters are subqueries on the small tables); the findings and
vulnerabilities pages pick the page on findings alone, then join only its rows; sync
transactions get a 5-minute timeout instead of Prisma's 5 s, which aborted the snapshot of
large clusters.

## Consequences

- Two small tables and a migration with a backfill.
- A platform admin may see a fleet trend point up to two minutes old.
- Partial scopes over many clusters still pay for a live count; cached for two minutes.
