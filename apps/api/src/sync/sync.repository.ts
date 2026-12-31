import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { Prisma, type SyncStatus } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  excludedNamespacesOf,
  isCounted,
  scopedSuppressionsOf,
  type VulnerabilityPolicy,
} from '../settings/vulnerability-policy.js';
import type { CatalogEntry, NormalizedReport, ReportKey } from './trivy-report.js';

/**
 * Sync transactions can be slow on large clusters (a report with thousands of findings,
 * the daily snapshot of a cluster with a million occurrences). Prisma's default of 5 s
 * aborted them under load; the collector has no user waiting on it.
 */
export const SYNC_TRANSACTION_OPTIONS = { maxWait: 30_000, timeout: 300_000 } as const;

/** Transaction-level advisory lock that serializes updates of daily_fleet_stats. */
const FLEET_STATS_LOCK = Prisma.sql`SELECT pg_advisory_xact_lock(${0x56_46_53_54}::int, 1)`; // "VFST"

/** Fills the fleet-wide unique counts of days that have none (after a cluster deletion). */
export const REBUILD_FLEET_STATS = Prisma.sql`
  INSERT INTO daily_fleet_stats (date, "uniqueVulnerabilities")
  SELECT d.date, COUNT(*)::int
  FROM (
    SELECT DISTINCT dv.date, dv."vulnerabilityId"
    FROM daily_namespace_vulnerabilities dv
    WHERE NOT EXISTS (SELECT 1 FROM daily_fleet_stats s WHERE s.date = dv.date)
  ) d
  GROUP BY d.date
  ON CONFLICT (date) DO NOTHING`;

export interface DueCluster {
  id: string;
  name: string;
  manual: boolean;
}

export interface ClusterCredentials {
  id: string;
  name: string;
  apiUrl: string;
  caCertPem: string;
  tokenCiphertext: Uint8Array<ArrayBuffer>;
  tokenIv: Uint8Array<ArrayBuffer>;
  tokenAuthTag: Uint8Array<ArrayBuffer>;
  tokenKeyVersion: string;
}

export interface RunCounters {
  pages: number;
  reportsSeen: number;
  reportsWritten: number;
  reportsUnchanged: number;
  reportsSkipped: number;
  reportsDeleted: number;
  findingsWritten: number;
}

const keyOf = (namespace: string, name: string) => `${namespace}/${name}`;

/** All database access of the collector. */
@Injectable()
export class SyncRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  /** Enabled clusters whose interval elapsed, or with a manual sync request. */
  async findDueClusters(
    now: Date,
    exclude: readonly string[],
    limit: number,
  ): Promise<DueCluster[]> {
    const excluded = exclude.length > 0 ? exclude : ['00000000-0000-0000-0000-000000000000'];
    const rows = await this.prisma.$queryRaw<{ id: string; name: string; manual: boolean }[]>`
      SELECT id, name, ("syncRequestedAt" IS NOT NULL) AS manual
      FROM clusters
      WHERE enabled
        AND id <> ALL(${excluded}::uuid[])
        AND (
          "syncRequestedAt" IS NOT NULL
          OR "lastSyncStartedAt" IS NULL
          OR "lastSyncStartedAt" + make_interval(secs => "syncIntervalSeconds") <= ${now}
        )
      ORDER BY ("syncRequestedAt" IS NULL), "lastSyncStartedAt" NULLS FIRST
      LIMIT ${limit}`;
    return rows;
  }

  findCredentials(clusterId: string): Promise<ClusterCredentials | null> {
    return this.prisma.cluster.findUnique({
      where: { id: clusterId },
      select: {
        id: true,
        name: true,
        apiUrl: true,
        caCertPem: true,
        tokenCiphertext: true,
        tokenIv: true,
        tokenAuthTag: true,
        tokenKeyVersion: true,
      },
    });
  }

  /**
   * Opens a run. Called while holding the cluster lock, so any other RUNNING run of
   * this cluster belongs to a process that died: it is closed as FAILED.
   */
  async startRun(clusterId: string, trigger: 'schedule' | 'manual', now: Date): Promise<string> {
    const id = randomUUID();
    await this.prisma.$transaction([
      this.prisma.syncRun.updateMany({
        where: { clusterId, status: 'RUNNING' },
        data: { status: 'FAILED', finishedAt: now, errorMessage: 'Interrupted' },
      }),
      this.prisma.syncRun.create({ data: { id, clusterId, trigger, startedAt: now } }),
      this.prisma.cluster.update({
        where: { id: clusterId },
        data: { lastSyncStartedAt: now, syncRequestedAt: null },
      }),
    ]);
    return id;
  }

  /** Content hashes of the given reports, keyed by "namespace/name". */
  async findHashes(
    clusterId: string,
    keys: readonly ReportKey[],
  ): Promise<Map<string, { id: string; contentHash: string }>> {
    if (keys.length === 0) return new Map();
    const rows = await this.prisma.vulnerabilityReport.findMany({
      where: {
        clusterId,
        OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })),
      },
      select: { id: true, namespace: true, name: true, contentHash: true },
    });
    return new Map(rows.map((row) => [keyOf(row.namespace, row.name), row]));
  }

  async markSeen(ids: readonly string[], runId: string, now: Date): Promise<void> {
    if (ids.length === 0) return;
    await this.prisma.vulnerabilityReport.updateMany({
      where: { id: { in: [...ids] } },
      data: { lastSeenSyncRunId: runId, lastSeenAt: now },
    });
  }

  /** Marks reports that failed validation as seen, so they are not swept. */
  async markSeenByKeys(
    clusterId: string,
    keys: readonly ReportKey[],
    runId: string,
    now: Date,
  ): Promise<void> {
    if (keys.length === 0) return;
    await this.prisma.vulnerabilityReport.updateMany({
      where: { clusterId, OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })) },
      data: { lastSeenSyncRunId: runId, lastSeenAt: now },
    });
  }

  /** Upserts CVE catalog entries in a stable order (avoids deadlocks between syncs). */
  async upsertCatalog(entries: readonly CatalogEntry[]): Promise<void> {
    if (entries.length === 0) return;
    const sorted = [...entries].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const chunkSize = 1_000;
    for (let start = 0; start < sorted.length; start += chunkSize) {
      const chunk = sorted.slice(start, start + chunkSize);
      await this.prisma.$executeRaw`
        INSERT INTO vulnerabilities (id, title, description, "primaryLink", "publishedAt", "lastModifiedAt", "updatedAt")
        SELECT v.id, v.title, v.description, v.link, v.published::timestamp(3), v.modified::timestamp(3), now()
        FROM unnest(
          ${chunk.map((e) => e.id)}::text[],
          ${chunk.map((e) => e.title)}::text[],
          ${chunk.map((e) => e.description)}::text[],
          ${chunk.map((e) => e.primaryLink)}::text[],
          ${chunk.map((e) => e.publishedAt?.toISOString() ?? null)}::text[],
          ${chunk.map((e) => e.lastModifiedAt?.toISOString() ?? null)}::text[]
        ) AS v(id, title, description, link, published, modified)
        ON CONFLICT (id) DO UPDATE SET
          title = COALESCE(EXCLUDED.title, vulnerabilities.title),
          description = COALESCE(EXCLUDED.description, vulnerabilities.description),
          "primaryLink" = COALESCE(EXCLUDED."primaryLink", vulnerabilities."primaryLink"),
          "publishedAt" = COALESCE(EXCLUDED."publishedAt", vulnerabilities."publishedAt"),
          "lastModifiedAt" = COALESCE(EXCLUDED."lastModifiedAt", vulnerabilities."lastModifiedAt"),
          "updatedAt" = now()
        WHERE (vulnerabilities.title, vulnerabilities.description, vulnerabilities."primaryLink",
               vulnerabilities."publishedAt", vulnerabilities."lastModifiedAt")
          IS DISTINCT FROM
              (COALESCE(EXCLUDED.title, vulnerabilities.title),
               COALESCE(EXCLUDED.description, vulnerabilities.description),
               COALESCE(EXCLUDED."primaryLink", vulnerabilities."primaryLink"),
               COALESCE(EXCLUDED."publishedAt", vulnerabilities."publishedAt"),
               COALESCE(EXCLUDED."lastModifiedAt", vulnerabilities."lastModifiedAt"))`;
    }
  }

  /**
   * Writes one changed report and replaces its findings, atomically. Findings are marked
   * counted under the policy and the report counts include only those; superseded
   * reports are resolved by applyPolicy() once the listing is complete.
   */
  async writeReport(
    clusterId: string,
    runId: string,
    report: NormalizedReport,
    now: Date,
    policy: Pick<
      VulnerabilityPolicy,
      'severities' | 'suppressed' | 'scopedSuppressions' | 'excludedNamespaces'
    >,
  ): Promise<number> {
    // Cluster-scoped reports ('' namespace) are never excluded.
    const excluded =
      report.namespace !== '' && excludedNamespacesOf(policy, clusterId).includes(report.namespace);
    const location = { clusterId, namespace: report.namespace, image: report.image };
    const findings = report.findings.map((finding) => ({
      ...finding,
      counted: !excluded && isCounted(policy, finding, location),
    }));
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
    let fixable = 0;
    for (const finding of findings) {
      if (!finding.counted) continue;
      counts[finding.severity] += 1;
      if (finding.hasFix) fixable += 1;
    }
    const counted = findings.filter((finding) => finding.counted).length;
    return this.prisma.$transaction(async (tx) => {
      const { registry, repository, tag, digest } = report.image;
      await tx.$executeRaw`
        INSERT INTO images (id, registry, repository, tag, digest)
        VALUES (${randomUUID()}::uuid, ${registry}, ${repository}, ${tag}, ${digest})
        ON CONFLICT (registry, repository, tag, digest) DO NOTHING`;
      const image = await tx.image.findUniqueOrThrow({
        where: { registry_repository_tag_digest: { registry, repository, tag, digest } },
        select: { id: true },
      });

      const data = {
        scope: report.scope,
        uid: report.uid,
        resourceVersion: report.resourceVersion,
        contentHash: report.contentHash,
        resourceKind: report.resourceKind,
        resourceName: report.resourceName,
        workloadKey: report.workloadKey,
        superseded: false,
        excluded,
        resourceNamespace: report.resourceNamespace,
        containerName: report.containerName,
        imageId: image.id,
        osFamily: report.osFamily,
        osName: report.osName,
        osEosl: report.osEosl,
        scannerName: report.scannerName,
        scannerVersion: report.scannerVersion,
        criticalCount: counts.CRITICAL,
        highCount: counts.HIGH,
        mediumCount: counts.MEDIUM,
        lowCount: counts.LOW,
        unknownCount: counts.UNKNOWN,
        findingCount: counted,
        fixableCount: fixable,
        reportUpdatedAt: report.reportUpdatedAt,
        lastSeenAt: now,
        lastSeenSyncRunId: runId,
      };
      const saved = await tx.vulnerabilityReport.upsert({
        where: {
          clusterId_namespace_name: { clusterId, namespace: report.namespace, name: report.name },
        },
        create: {
          id: randomUUID(),
          clusterId,
          namespace: report.namespace,
          name: report.name,
          firstSeenAt: now,
          ...data,
        },
        update: data,
        select: { id: true },
      });

      await tx.finding.deleteMany({ where: { reportId: saved.id } });
      if (findings.length > 0) {
        await tx.finding.createMany({
          data: findings.map((finding) => ({
            ...finding,
            reportId: saved.id,
            clusterId,
            namespace: report.namespace,
          })),
        });
      }
      return report.findings.length;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /**
   * Deletes reports of the cluster that were not seen in this run. Only called after
   * a complete and successful listing.
   */
  async sweep(clusterId: string, runId: string): Promise<number> {
    const result = await this.prisma.vulnerabilityReport.deleteMany({
      where: { clusterId, lastSeenSyncRunId: { not: runId } },
    });
    return result.count;
  }

  /**
   * Brings the cluster's stored data in line with the policy, in one transaction:
   * 1. superseded reports: older revisions of a workload and container (docs/adr/0016);
   * 2. excluded reports: in a namespace excluded from the reports (docs/adr/0018);
   * 3. findings.counted: counted severity, no active suppression, current report that is
   *    not excluded;
   * 4. report counts, from counted findings only;
   * 5. the fingerprint of the policy the data now reflects.
   * Must run under the cluster lock. Returns the number of findings that changed.
   */
  async applyPolicy(clusterId: string, policy: VulnerabilityPolicy): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`
        UPDATE vulnerability_reports r SET superseded = s.superseded
        FROM (
          SELECT id, row_number() OVER (
                   PARTITION BY namespace, "resourceKind", "workloadKey", "containerName"
                   ORDER BY "reportUpdatedAt" DESC, "firstSeenAt" DESC, name DESC) > 1 AS superseded
          FROM vulnerability_reports WHERE "clusterId" = ${clusterId}::uuid
        ) s
        WHERE r.id = s.id AND r.superseded <> s.superseded`;
      const excluded = excludedNamespacesOf(policy, clusterId);
      await tx.$executeRaw`
        UPDATE vulnerability_reports SET excluded = NOT excluded
        WHERE "clusterId" = ${clusterId}::uuid
          AND excluded <> (namespace <> '' AND namespace = ANY(${excluded}::text[]))`;
      // Same rule as isCounted(). CASE: the correlated check only runs for the few findings
      // whose vulnerability has a scoped suppression.
      const scoped = scopedSuppressionsOf(policy, clusterId);
      const suppressedInScope =
        scoped.length === 0
          ? Prisma.sql`false`
          : Prisma.sql`CASE
              WHEN upper(f."vulnerabilityId") = ANY(${[...new Set(scoped.map((s) => s.vulnerabilityId))]}::text[])
              THEN EXISTS (
                SELECT 1
                FROM unnest(
                  ${scoped.map((s) => s.vulnerabilityId)}::text[],
                  ${scoped.map((s) => s.namespace)}::text[],
                  ${scoped.map((s) => s.image)}::text[],
                  ${scoped.map((s) => s.packageName)}::text[]
                ) AS s(vulnerability, namespace, image, package)
                CROSS JOIN LATERAL (
                  SELECT concat_ws('/', NULLIF(i.registry, ''), i.repository) AS name, i.tag
                  FROM images i WHERE i.id = r."imageId"
                ) img
                WHERE s.vulnerability = upper(f."vulnerabilityId")
                  AND (s.namespace IS NULL OR s.namespace = f.namespace)
                  AND (s.image IS NULL OR s.image = img.name
                       OR (img.tag <> '' AND s.image = img.name || ':' || img.tag))
                  AND (s.package IS NULL OR s.package = f."packageName"))
              ELSE false END`;
      const changed = await tx.$executeRaw`
        UPDATE findings f SET counted = NOT f.counted
        FROM vulnerability_reports r
        WHERE r.id = f."reportId" AND f."clusterId" = ${clusterId}::uuid
          AND f.counted <> (
            f.severity = ANY(${policy.severities}::"Severity"[])
            AND NOT r.superseded
            AND NOT r.excluded
            AND upper(f."vulnerabilityId") <> ALL(${policy.suppressed}::text[])
            AND NOT ${suppressedInScope})`;
      await tx.$executeRaw`
        UPDATE vulnerability_reports r SET
          "criticalCount" = c.critical, "highCount" = c.high, "mediumCount" = c.medium,
          "lowCount" = c.low, "unknownCount" = c.unknown, "findingCount" = c.total,
          "fixableCount" = c.fixable
        FROM (
          SELECT r2.id,
                 COUNT(f.id) FILTER (WHERE f.severity = 'CRITICAL')::int AS critical,
                 COUNT(f.id) FILTER (WHERE f.severity = 'HIGH')::int AS high,
                 COUNT(f.id) FILTER (WHERE f.severity = 'MEDIUM')::int AS medium,
                 COUNT(f.id) FILTER (WHERE f.severity = 'LOW')::int AS low,
                 COUNT(f.id) FILTER (WHERE f.severity = 'UNKNOWN')::int AS unknown,
                 COUNT(f.id)::int AS total,
                 COUNT(f.id) FILTER (WHERE f."hasFix")::int AS fixable
          FROM vulnerability_reports r2
          LEFT JOIN findings f ON f."reportId" = r2.id AND f.counted
          WHERE r2."clusterId" = ${clusterId}::uuid
          GROUP BY r2.id
        ) c
        WHERE r.id = c.id
          AND (r."criticalCount", r."highCount", r."mediumCount", r."lowCount", r."unknownCount",
               r."findingCount", r."fixableCount")
              IS DISTINCT FROM (c.critical, c.high, c.medium, c.low, c.unknown, c.total, c.fixable)`;
      const reportCount = await tx.vulnerabilityReport.count({
        where: { clusterId, superseded: false, excluded: false },
      });
      const findingCount = await tx.finding.count({ where: { clusterId, counted: true } });
      await tx.cluster.update({
        where: { id: clusterId },
        data: { policyFingerprint: policy.fingerprint, reportCount, findingCount },
      });
      return changed;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Recomputes today's snapshot rows for the cluster from current, counted data. */
  async refreshDailySnapshot(clusterId: string, day: string): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`
        DELETE FROM daily_namespace_stats WHERE "clusterId" = ${clusterId}::uuid AND date = ${day}::date`;
      await tx.$executeRaw`
        INSERT INTO daily_namespace_stats
          (date, "clusterId", namespace, reports, occurrences, "criticalCount", "highCount",
           "mediumCount", "lowCount", "unknownCount", "fixableCount", "uniqueVulnerabilities")
        SELECT ${day}::date, r."clusterId", r.namespace, COUNT(*)::int, SUM(r."findingCount")::int,
               SUM(r."criticalCount")::int, SUM(r."highCount")::int, SUM(r."mediumCount")::int,
               SUM(r."lowCount")::int, SUM(r."unknownCount")::int, SUM(r."fixableCount")::int,
               COALESCE(MAX(u.unique_count), 0)::int
        FROM vulnerability_reports r
        LEFT JOIN (
          -- COUNT(*) over DISTINCT pairs: hashes, where COUNT(DISTINCT) sorts per group.
          SELECT p.namespace, COUNT(*) AS unique_count
          FROM (SELECT DISTINCT namespace, "vulnerabilityId" FROM findings
                WHERE "clusterId" = ${clusterId}::uuid AND counted) p
          GROUP BY p.namespace
        ) u ON u.namespace = r.namespace
        WHERE r."clusterId" = ${clusterId}::uuid AND NOT r.superseded AND NOT r.excluded
        GROUP BY r."clusterId", r.namespace`;
      await tx.$executeRaw`
        DELETE FROM daily_namespace_vulnerabilities
        WHERE "clusterId" = ${clusterId}::uuid AND date = ${day}::date`;
      // Enum order is CRITICAL < HIGH < ... so MIN() is the most severe.
      await tx.$executeRaw`
        INSERT INTO daily_namespace_vulnerabilities
          (date, "clusterId", namespace, "vulnerabilityId", severity, fixable)
        SELECT ${day}::date, "clusterId", namespace, "vulnerabilityId", MIN(severity), bool_or("hasFix")
        FROM findings WHERE "clusterId" = ${clusterId}::uuid AND counted
        GROUP BY "clusterId", namespace, "vulnerabilityId"`;
      await tx.$executeRaw`
        INSERT INTO daily_cluster_stats (date, "clusterId", "uniqueVulnerabilities")
        SELECT ${day}::date, ${clusterId}::uuid, COUNT(DISTINCT "vulnerabilityId")::int
        FROM daily_namespace_vulnerabilities
        WHERE "clusterId" = ${clusterId}::uuid AND date = ${day}::date
        ON CONFLICT (date, "clusterId") DO UPDATE
          SET "uniqueVulnerabilities" = EXCLUDED."uniqueVulnerabilities"`;
      // Serialized: the last transaction to get here sees every committed cluster of the day.
      await tx.$executeRaw`${FLEET_STATS_LOCK}`;
      await tx.$executeRaw`
        INSERT INTO daily_fleet_stats (date, "uniqueVulnerabilities")
        SELECT ${day}::date, COUNT(*)::int
        FROM (SELECT DISTINCT "vulnerabilityId" FROM daily_namespace_vulnerabilities
              WHERE date = ${day}::date) d
        ON CONFLICT (date) DO UPDATE
          SET "uniqueVulnerabilities" = EXCLUDED."uniqueVulnerabilities"`;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  async finishRun(
    clusterId: string,
    runId: string,
    outcome: {
      status: SyncStatus;
      startedAt: Date;
      finishedAt: Date;
      counters: RunCounters;
      errorMessage: string | null;
    },
  ): Promise<void> {
    const durationMs = outcome.finishedAt.getTime() - outcome.startedAt.getTime();
    const completed = outcome.status === 'SUCCESS' || outcome.status === 'PARTIAL';
    const [reportCount, findingCount] = await Promise.all([
      // What the dashboard shows: current reports and counted findings.
      this.prisma.vulnerabilityReport.count({
        where: { clusterId, superseded: false, excluded: false },
      }),
      this.prisma.finding.count({ where: { clusterId, counted: true } }),
    ]);
    await this.prisma.$transaction([
      this.prisma.syncRun.update({
        where: { id: runId },
        data: {
          status: outcome.status,
          finishedAt: outcome.finishedAt,
          durationMs,
          errorMessage: outcome.errorMessage,
          ...outcome.counters,
        },
      }),
      this.prisma.cluster.update({
        where: { id: clusterId },
        data: {
          lastSyncFinishedAt: outcome.finishedAt,
          lastSyncStatus: outcome.status,
          lastSyncError: outcome.errorMessage,
          lastSyncDurationMs: durationMs,
          reportCount,
          findingCount,
          ...(completed ? { lastSuccessfulSyncAt: outcome.finishedAt } : {}),
        },
      }),
    ]);
  }

  /** Recomputes fleet-wide unique counts for days that lost theirs. Returns the days filled. */
  async rebuildFleetStats(): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`${FLEET_STATS_LOCK}`;
      return tx.$executeRaw`${REBUILD_FLEET_STATS}`;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Deletes history older than the retention windows. */
  async purgeHistory(cutoffs: {
    dailyStats: Date;
    dailyCves: Date;
    syncRuns: Date;
    connectionTests: Date;
    audit: Date;
    /** Sessions idle since before this time are expired. */
    sessionsIdle: Date;
    now: Date;
  }): Promise<Record<string, number>> {
    // One statement at a time: each is independent, and a single transaction over
    // millions of rows would exceed the transaction timeout.
    const stats = await this.prisma.dailyNamespaceStat.deleteMany({
      where: { date: { lt: cutoffs.dailyStats } },
    });
    const cves = await this.prisma.dailyNamespaceVulnerability.deleteMany({
      where: { date: { lt: cutoffs.dailyCves } },
    });
    await this.prisma.dailyClusterStat.deleteMany({ where: { date: { lt: cutoffs.dailyCves } } });
    await this.prisma.dailyFleetStat.deleteMany({ where: { date: { lt: cutoffs.dailyCves } } });
    const runs = await this.prisma.syncRun.deleteMany({
      where: { startedAt: { lt: cutoffs.syncRuns }, status: { not: 'RUNNING' } },
    });
    const tests = await this.prisma.connectionTest.deleteMany({
      where: { requestedAt: { lt: cutoffs.connectionTests } },
    });
    const audit = await this.prisma.auditEvent.deleteMany({
      where: { occurredAt: { lt: cutoffs.audit } },
    });
    const sessions = await this.prisma.session.deleteMany({
      where: {
        OR: [{ expiresAt: { lt: cutoffs.now } }, { lastSeenAt: { lt: cutoffs.sessionsIdle } }],
      },
    });
    const flows = await this.prisma.oidcLoginFlow.deleteMany({
      where: { expiresAt: { lt: cutoffs.now } },
    });
    return {
      dailyStats: stats.count,
      dailyCves: cves.count,
      syncRuns: runs.count,
      connectionTests: tests.count,
      audit: audit.count,
      sessions: sessions.count,
      oidcLoginFlows: flows.count,
    };
  }

  /** Atomically claims pending connection tests (safe with several collectors). */
  async claimConnectionTests(
    limit: number,
    now: Date,
  ): Promise<{ id: string; clusterId: string }[]> {
    return this.prisma.$queryRaw<{ id: string; clusterId: string }[]>`
      UPDATE connection_tests SET status = 'RUNNING', "startedAt" = ${now}
      WHERE id IN (
        SELECT id FROM connection_tests WHERE status = 'PENDING'
        ORDER BY "requestedAt" LIMIT ${limit} FOR UPDATE SKIP LOCKED
      )
      RETURNING id, "clusterId"`;
  }

  async completeConnectionTest(
    id: string,
    result: {
      succeeded: boolean;
      message: string;
      checks: { name: string; ok: boolean; message: string }[];
      startedAt: Date;
      finishedAt: Date;
    },
  ): Promise<void> {
    await this.prisma.connectionTest.update({
      where: { id },
      data: {
        status: result.succeeded ? 'SUCCEEDED' : 'FAILED',
        finishedAt: result.finishedAt,
        durationMs: result.finishedAt.getTime() - result.startedAt.getTime(),
        message: result.message,
        details: { checks: result.checks },
      },
    });
  }

  /** Re-queues tests left RUNNING by a collector that died. */
  async requeueStaleConnectionTests(olderThan: Date): Promise<number> {
    const result = await this.prisma.connectionTest.updateMany({
      where: { status: 'RUNNING', startedAt: { lt: olderThan } },
      data: { status: 'PENDING', startedAt: null },
    });
    return result.count;
  }
}

export { keyOf as reportKeyOf };
