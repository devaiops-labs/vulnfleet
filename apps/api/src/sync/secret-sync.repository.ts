import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import type { SecretStatus } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { NormalizedSecretReport } from './exposed-secret-report.js';
import { SYNC_TRANSACTION_OPTIONS } from './sync.repository.js';
import type { ReportKey } from './trivy-report.js';

export interface SecretCounters {
  pages: number;
  seen: number;
  written: number;
  unchanged: number;
  skipped: number;
  deleted: number;
}

export const emptySecretCounters = (): SecretCounters => ({
  pages: 0,
  seen: 0,
  written: 0,
  unchanged: 0,
  skipped: 0,
  deleted: 0,
});

const keyOf = (namespace: string, name: string) => `${namespace}/${name}`;

/** Database access of the exposed secret stage of the collector (docs/adr/0023). */
@Injectable()
export class SecretSyncRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async findHashes(
    clusterId: string,
    keys: readonly ReportKey[],
  ): Promise<Map<string, { id: string; contentHash: string }>> {
    if (keys.length === 0) return new Map();
    const rows = await this.prisma.secretReport.findMany({
      where: { clusterId, OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })) },
      select: { id: true, namespace: true, name: true, contentHash: true },
    });
    return new Map(rows.map((row) => [keyOf(row.namespace, row.name), row]));
  }

  async markSeen(ids: readonly string[], runId: string, now: Date): Promise<void> {
    if (ids.length === 0) return;
    await this.prisma.secretReport.updateMany({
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
    await this.prisma.secretReport.updateMany({
      where: { clusterId, OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })) },
      data: { lastSeenSyncRunId: runId, lastSeenAt: now },
    });
  }

  /** Writes one changed report and replaces its secrets (already masked). */
  async writeReport(
    clusterId: string,
    runId: string,
    report: NormalizedSecretReport,
    now: Date,
    excludedNamespaces: readonly string[],
  ): Promise<void> {
    const excluded = excludedNamespaces.includes(report.namespace);
    await this.prisma.$transaction(async (tx) => {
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
        uid: report.uid,
        resourceVersion: report.resourceVersion,
        contentHash: report.contentHash,
        resourceKind: report.resourceKind,
        resourceName: report.resourceName,
        resourceNamespace: report.resourceNamespace,
        containerName: report.containerName,
        workloadKey: report.workloadKey,
        imageId: image.id,
        scannerName: report.scannerName,
        scannerVersion: report.scannerVersion,
        criticalCount: report.counts.CRITICAL,
        highCount: report.counts.HIGH,
        mediumCount: report.counts.MEDIUM,
        lowCount: report.counts.LOW,
        unknownCount: report.counts.UNKNOWN,
        secretCount: report.secrets.length,
        superseded: false,
        excluded,
        reportUpdatedAt: report.reportUpdatedAt,
        lastSeenAt: now,
        lastSeenSyncRunId: runId,
      };
      const saved = await tx.secretReport.upsert({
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
      await tx.secretFinding.deleteMany({ where: { reportId: saved.id } });
      if (report.secrets.length > 0) {
        await tx.secretFinding.createMany({
          data: report.secrets.map((secret) => ({
            reportId: saved.id,
            clusterId,
            namespace: report.namespace,
            ruleId: secret.ruleId,
            title: secret.title,
            category: secret.category,
            severity: secret.severity,
            target: secret.target,
            match: secret.match,
          })),
        });
      }
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Deletes reports not seen in this run. Only after a complete listing. */
  async sweep(clusterId: string, runId: string): Promise<number> {
    const result = await this.prisma.secretReport.deleteMany({
      where: { clusterId, lastSeenSyncRunId: { not: runId } },
    });
    return result.count;
  }

  /**
   * Older revisions of a workload are superseded and reports in excluded namespaces are
   * left out, as for vulnerability reports (docs/adr/0016, docs/adr/0018). Returns the number
   * of reports the portal shows.
   */
  async applyState(clusterId: string, excludedNamespaces: readonly string[]): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`
        UPDATE secret_reports r SET superseded = s.superseded
        FROM (
          SELECT id, row_number() OVER (
                   PARTITION BY namespace, "resourceKind", "workloadKey", "containerName"
                   ORDER BY "reportUpdatedAt" DESC, "firstSeenAt" DESC, name DESC) > 1 AS superseded
          FROM secret_reports WHERE "clusterId" = ${clusterId}::uuid
        ) s
        WHERE r.id = s.id AND r.superseded <> s.superseded`;
      await tx.$executeRaw`
        UPDATE secret_reports SET excluded = NOT excluded
        WHERE "clusterId" = ${clusterId}::uuid
          AND excluded <> (namespace = ANY(${[...excludedNamespaces]}::text[]))`;
      const count = await tx.secretReport.count({
        where: { clusterId, superseded: false, excluded: false },
      });
      await tx.cluster.update({ where: { id: clusterId }, data: { secretReportCount: count } });
      return count;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Stores the outcome of the exposed secret stage on the run and the cluster. */
  async finish(
    clusterId: string,
    runId: string,
    outcome: { status: SecretStatus; error: string | null; counters: SecretCounters; at: Date },
  ): Promise<void> {
    await this.prisma.$transaction([
      this.prisma.syncRun.update({
        where: { id: runId },
        data: {
          secretStatus: outcome.status,
          secretError: outcome.error,
          secretReportsSeen: outcome.counters.seen,
          secretReportsWritten: outcome.counters.written,
          secretReportsDeleted: outcome.counters.deleted,
        },
      }),
      this.prisma.cluster.update({
        where: { id: clusterId },
        data: {
          secretStatus: outcome.status,
          secretError: outcome.error,
          ...(outcome.status === 'AVAILABLE' ? { secretSyncedAt: outcome.at } : {}),
        },
      }),
    ]);
  }
}
