import { randomUUID } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { Inject, Injectable } from '@nestjs/common';
import { Prisma, type SbomStatus } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { NormalizedComponent, NormalizedSbomReport } from './sbom-report.js';
import { SYNC_TRANSACTION_OPTIONS } from './sync.repository.js';
import type { ReportKey } from './trivy-report.js';

/**
 * Image SBOMs are shared between clusters. Writers hold this advisory lock shared; the
 * removal of SBOMs no report uses any more holds it exclusively, so it never removes one a
 * concurrent sync is about to point a report to.
 */
const SBOM_LOCK_KEY = 0x56_46_53_42; // "VFSB"
const SHARED_LOCK = Prisma.sql`SELECT pg_advisory_xact_lock_shared(${SBOM_LOCK_KEY}::int, 1)`;
const EXCLUSIVE_LOCK = Prisma.sql`SELECT pg_advisory_xact_lock(${SBOM_LOCK_KEY}::int, 1)`;

const COMPONENT_CHUNK = 2_000;

export interface SbomCounters {
  pages: number;
  seen: number;
  written: number;
  unchanged: number;
  skipped: number;
  deleted: number;
}

export const emptySbomCounters = (): SbomCounters => ({
  pages: 0,
  seen: 0,
  written: 0,
  unchanged: 0,
  skipped: 0,
  deleted: 0,
});

const keyOf = (namespace: string, name: string) => `${namespace}/${name}`;

/** Database access of the SBOM stage of the collector (docs/adr/0021). */
@Injectable()
export class SbomSyncRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async findHashes(
    clusterId: string,
    keys: readonly ReportKey[],
  ): Promise<Map<string, { id: string; contentHash: string }>> {
    if (keys.length === 0) return new Map();
    const rows = await this.prisma.sbomReport.findMany({
      where: { clusterId, OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })) },
      select: { id: true, namespace: true, name: true, contentHash: true },
    });
    return new Map(rows.map((row) => [keyOf(row.namespace, row.name), row]));
  }

  async markSeen(ids: readonly string[], runId: string, now: Date): Promise<void> {
    if (ids.length === 0) return;
    await this.prisma.sbomReport.updateMany({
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
    await this.prisma.sbomReport.updateMany({
      where: { clusterId, OR: keys.map((key) => ({ namespace: key.namespace, name: key.name })) },
      data: { lastSeenSyncRunId: runId, lastSeenAt: now },
    });
  }

  /**
   * Writes one changed report. The image SBOM is shared: its components are replaced only
   * when the BOM itself changed, so the same image in many workloads is stored once.
   */
  async writeReport(
    clusterId: string,
    runId: string,
    report: NormalizedSbomReport,
    now: Date,
    excludedNamespaces: readonly string[],
  ): Promise<void> {
    const excluded = report.namespace !== '' && excludedNamespaces.includes(report.namespace);
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`${SHARED_LOCK}`;
      const { registry, repository, tag, digest } = report.image;
      await tx.$executeRaw`
        INSERT INTO images (id, registry, repository, tag, digest)
        VALUES (${randomUUID()}::uuid, ${registry}, ${repository}, ${tag}, ${digest})
        ON CONFLICT (registry, repository, tag, digest) DO NOTHING`;
      const image = await tx.image.findUniqueOrThrow({
        where: { registry_repository_tag_digest: { registry, repository, tag, digest } },
        select: { id: true },
      });

      await tx.$executeRaw`
        INSERT INTO image_sboms (id, "imageKey", "imageId", "bomHash", "scannerName", "scannerVersion",
                                 "componentCount", "dependencyCount", "bomGzip", "bomBytes",
                                 "reportUpdatedAt", "updatedAt")
        VALUES (${randomUUID()}::uuid, ${report.imageKey}, ${image.id}::uuid, '', '', '', 0, 0,
                ''::bytea, 0, ${report.reportUpdatedAt}, now())
        ON CONFLICT ("imageKey") DO NOTHING`;
      // Row lock: two syncs writing the same image SBOM take turns.
      const [sbom] = await tx.$queryRaw<{ id: string; bomHash: string; reportUpdatedAt: Date }[]>`
        SELECT id, "bomHash", "reportUpdatedAt" FROM image_sboms
        WHERE "imageKey" = ${report.imageKey} FOR UPDATE`;
      if (!sbom) throw new Error('Image SBOM row missing after insert');

      if (sbom.bomHash !== report.bomHash) {
        const bomGzip = gzipSync(Buffer.from(report.bomJson, 'utf8'));
        await tx.imageSbom.update({
          where: { id: sbom.id },
          data: {
            imageId: image.id,
            bomHash: report.bomHash,
            specVersion: report.specVersion,
            serialNumber: report.serialNumber,
            osFamily: report.osFamily,
            osName: report.osName,
            scannerName: report.scannerName,
            scannerVersion: report.scannerVersion,
            componentCount: report.components.length,
            dependencyCount: report.dependencyCount,
            bomGzip: new Uint8Array(bomGzip),
            bomBytes: Buffer.byteLength(report.bomJson, 'utf8'),
            reportUpdatedAt: report.reportUpdatedAt,
          },
        });
        await tx.sbomComponent.deleteMany({ where: { imageSbomId: sbom.id } });
        await insertComponents(tx, sbom.id, report.components);
      } else if (report.reportUpdatedAt > sbom.reportUpdatedAt) {
        await tx.imageSbom.update({
          where: { id: sbom.id },
          data: { imageId: image.id, reportUpdatedAt: report.reportUpdatedAt },
        });
      }

      const data = {
        scope: report.scope,
        uid: report.uid,
        resourceVersion: report.resourceVersion,
        contentHash: report.contentHash,
        resourceKind: report.resourceKind,
        resourceName: report.resourceName,
        resourceNamespace: report.resourceNamespace,
        containerName: report.containerName,
        workloadKey: report.workloadKey,
        imageId: image.id,
        imageSbomId: sbom.id,
        superseded: false,
        excluded,
        reportUpdatedAt: report.reportUpdatedAt,
        lastSeenAt: now,
        lastSeenSyncRunId: runId,
      };
      await tx.sbomReport.upsert({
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
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Deletes SBOM reports not seen in this run. Only after a complete listing. */
  async sweep(clusterId: string, runId: string): Promise<number> {
    const result = await this.prisma.sbomReport.deleteMany({
      where: { clusterId, lastSeenSyncRunId: { not: runId } },
    });
    return result.count;
  }

  /** Removes image SBOMs (and their components) that no report uses any more. */
  async deleteUnusedSboms(): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`${EXCLUSIVE_LOCK}`;
      return tx.$executeRaw`
        DELETE FROM image_sboms s
        WHERE NOT EXISTS (SELECT 1 FROM sbom_reports r WHERE r."imageSbomId" = s.id)`;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /**
   * Older revisions of a workload are superseded and reports in excluded namespaces are
   * left out, as for vulnerability reports (docs/adr/0016, docs/adr/0018). Returns the number
   * of reports the portal shows.
   */
  async applyState(clusterId: string, excludedNamespaces: readonly string[]): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`
        UPDATE sbom_reports r SET superseded = s.superseded
        FROM (
          SELECT id, row_number() OVER (
                   PARTITION BY namespace, "resourceKind", "workloadKey", "containerName"
                   ORDER BY "reportUpdatedAt" DESC, "firstSeenAt" DESC, name DESC) > 1 AS superseded
          FROM sbom_reports WHERE "clusterId" = ${clusterId}::uuid
        ) s
        WHERE r.id = s.id AND r.superseded <> s.superseded`;
      await tx.$executeRaw`
        UPDATE sbom_reports SET excluded = NOT excluded
        WHERE "clusterId" = ${clusterId}::uuid
          AND excluded <> (namespace <> '' AND namespace = ANY(${[...excludedNamespaces]}::text[]))`;
      const count = await tx.sbomReport.count({
        where: { clusterId, superseded: false, excluded: false },
      });
      await tx.cluster.update({ where: { id: clusterId }, data: { sbomReportCount: count } });
      return count;
    }, SYNC_TRANSACTION_OPTIONS);
  }

  /** Stores the outcome of the SBOM stage on the run and the cluster. */
  async finish(
    clusterId: string,
    runId: string,
    outcome: { status: SbomStatus; error: string | null; counters: SbomCounters; at: Date },
  ): Promise<void> {
    await this.prisma.$transaction([
      this.prisma.syncRun.update({
        where: { id: runId },
        data: {
          sbomStatus: outcome.status,
          sbomError: outcome.error,
          sbomReportsSeen: outcome.counters.seen,
          sbomReportsWritten: outcome.counters.written,
          sbomReportsDeleted: outcome.counters.deleted,
        },
      }),
      this.prisma.cluster.update({
        where: { id: clusterId },
        data: {
          sbomStatus: outcome.status,
          sbomError: outcome.error,
          ...(outcome.status === 'AVAILABLE' ? { sbomSyncedAt: outcome.at } : {}),
        },
      }),
    ]);
  }
}

async function insertComponents(
  tx: Prisma.TransactionClient,
  imageSbomId: string,
  components: readonly NormalizedComponent[],
): Promise<void> {
  for (let start = 0; start < components.length; start += COMPONENT_CHUNK) {
    const chunk = components.slice(start, start + COMPONENT_CHUNK);
    // Licenses travel as JSON: unnest() of a text[][] would flatten them.
    await tx.$executeRaw`
      INSERT INTO sbom_components ("imageSbomId", "bomRef", type, name, "group", version, purl,
                                   ecosystem, licenses)
      SELECT ${imageSbomId}::uuid, c.bom_ref, c.type, c.name, c.grp, c.version, c.purl, c.ecosystem,
             ARRAY(SELECT jsonb_array_elements_text(c.licenses::jsonb))
      FROM unnest(
        ${chunk.map((c) => c.bomRef)}::text[],
        ${chunk.map((c) => c.type)}::text[],
        ${chunk.map((c) => c.name)}::text[],
        ${chunk.map((c) => c.group)}::text[],
        ${chunk.map((c) => c.version)}::text[],
        ${chunk.map((c) => c.purl)}::text[],
        ${chunk.map((c) => c.ecosystem)}::text[],
        ${chunk.map((c) => JSON.stringify(c.licenses))}::text[]
      ) AS c(bom_ref, type, name, grp, version, purl, ecosystem, licenses)`;
  }
}
