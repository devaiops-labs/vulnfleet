import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import type { ConfigAuditStatus } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { NormalizedConfigAuditReport } from './config-audit-report.js';
import { SYNC_TRANSACTION_OPTIONS } from './sync.repository.js';
import type { ReportKey } from './trivy-report.js';

export interface ConfigAuditCounters {
  pages: number;
  seen: number;
  written: number;
  unchanged: number;
  skipped: number;
  deleted: number;
}

export const emptyConfigAuditCounters = (): ConfigAuditCounters => ({
  pages: 0,
  seen: 0,
  written: 0,
  unchanged: 0,
  skipped: 0,
  deleted: 0,
});

const keyOf = (namespace: string, name: string) => `${namespace}/${name}`;

/** Database access of the config audit stage of the collector (docs/adr/0024). */
@Injectable()
export class ConfigAuditSyncRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async findHashes(
    clusterId: string,
    keys: readonly ReportKey[],
  ): Promise<Map<string, { id: string; contentHash: string }>> {
    if (keys.length === 0) return new Map();
    const rows = await this.prisma.configAuditReport.findMany({
      where: { clusterId, OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })) },
      select: { id: true, namespace: true, name: true, contentHash: true },
    });
    return new Map(rows.map((row) => [keyOf(row.namespace, row.name), row]));
  }

  async markSeen(ids: readonly string[], runId: string, now: Date): Promise<void> {
    if (ids.length === 0) return;
    await this.prisma.configAuditReport.updateMany({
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
    await this.prisma.configAuditReport.updateMany({
      where: { clusterId, OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })) },
      data: { lastSeenSyncRunId: runId, lastSeenAt: now },
    });
  }

  /** Writes one changed report and replaces its failed checks. */
  async writeReport(
    clusterId: string,
    runId: string,
    report: NormalizedConfigAuditReport,
    now: Date,
    excludedNamespaces: readonly string[],
  ): Promise<void> {
    const excluded = report.namespace !== '' && excludedNamespaces.includes(report.namespace);
    await this.prisma.$transaction(async (tx) => {
      const data = {
        scope: report.scope,
        uid: report.uid,
        resourceVersion: report.resourceVersion,
        contentHash: report.contentHash,
        resourceKind: report.resourceKind,
        resourceName: report.resourceName,
        resourceNamespace: report.resourceNamespace,
        workloadKey: report.workloadKey,
        scannerName: report.scannerName,
        scannerVersion: report.scannerVersion,
        criticalCount: report.counts.CRITICAL,
        highCount: report.counts.HIGH,
        mediumCount: report.counts.MEDIUM,
        lowCount: report.counts.LOW,
        unknownCount: report.counts.UNKNOWN,
        failedCount: report.checks.length,
        passedCount: report.passedChecks,
        superseded: false,
        excluded,
        reportUpdatedAt: report.reportUpdatedAt,
        lastSeenAt: now,
        lastSeenSyncRunId: runId,
      };
      const saved = await tx.configAuditReport.upsert({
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
      await tx.configAuditFinding.deleteMany({ where: { reportId: saved.id } });
      if (report.checks.length > 0) {
        await tx.configAuditFinding.createMany({
          data: report.checks.map((check) => ({
            reportId: saved.id,
            clusterId,
            namespace: report.namespace,
            checkId: check.checkId,
            title: check.title,
            description: check.description,
            category: check.category,
            severity: check.severity,
            messages: check.messages,
            remediation: check.remediation,
          })),
        });
      }
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Deletes reports not seen in this run. Only after a complete listing. */
  async sweep(clusterId: string, runId: string): Promise<number> {
    const result = await this.prisma.configAuditReport.deleteMany({
      where: { clusterId, lastSeenSyncRunId: { not: runId } },
    });
    return result.count;
  }

  /**
   * Older revisions of a workload are superseded and reports in excluded namespaces are
   * left out, as for vulnerability reports (docs/adr/0016, docs/adr/0018). Cluster-scoped
   * reports are never excluded. Returns the number of reports the portal shows.
   */
  async applyState(clusterId: string, excludedNamespaces: readonly string[]): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`
        UPDATE config_audit_reports r SET superseded = s.superseded
        FROM (
          SELECT id, row_number() OVER (
                   PARTITION BY namespace, "resourceKind", "workloadKey"
                   ORDER BY "reportUpdatedAt" DESC, "firstSeenAt" DESC, name DESC) > 1 AS superseded
          FROM config_audit_reports WHERE "clusterId" = ${clusterId}::uuid
        ) s
        WHERE r.id = s.id AND r.superseded <> s.superseded`;
      await tx.$executeRaw`
        UPDATE config_audit_reports SET excluded = NOT excluded
        WHERE "clusterId" = ${clusterId}::uuid
          AND excluded <> (namespace <> '' AND namespace = ANY(${[...excludedNamespaces]}::text[]))`;
      const count = await tx.configAuditReport.count({
        where: { clusterId, superseded: false, excluded: false },
      });
      await tx.cluster.update({
        where: { id: clusterId },
        data: { configAuditReportCount: count },
      });
      return count;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Stores the outcome of the config audit stage on the run and the cluster. */
  async finish(
    clusterId: string,
    runId: string,
    outcome: {
      status: ConfigAuditStatus;
      error: string | null;
      counters: ConfigAuditCounters;
      at: Date;
    },
  ): Promise<void> {
    await this.prisma.$transaction([
      this.prisma.syncRun.update({
        where: { id: runId },
        data: {
          configAuditStatus: outcome.status,
          configAuditError: outcome.error,
          configAuditReportsSeen: outcome.counters.seen,
          configAuditReportsWritten: outcome.counters.written,
          configAuditReportsDeleted: outcome.counters.deleted,
        },
      }),
      this.prisma.cluster.update({
        where: { id: clusterId },
        data: {
          configAuditStatus: outcome.status,
          configAuditError: outcome.error,
          ...(outcome.status === 'AVAILABLE' ? { configAuditSyncedAt: outcome.at } : {}),
        },
      }),
    ]);
  }
}
