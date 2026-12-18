import { Inject, Injectable } from '@nestjs/common';
import type { ClusterListQuery, SyncRunListQuery } from '@vulnfleet/shared';
import { parseSort } from '@vulnfleet/shared';
import { Prisma } from '../generated/prisma/client.js';
import type { Cluster, ConnectionTest, SyncRun } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

/** Cluster row without the encrypted token columns. */
export type ClusterRecord = Omit<
  Cluster,
  'tokenCiphertext' | 'tokenIv' | 'tokenAuthTag' | 'tokenKeyVersion'
>;

const PUBLIC_COLUMNS = {
  tokenCiphertext: false,
  tokenIv: false,
  tokenAuthTag: false,
  tokenKeyVersion: false,
} as const;

export interface EncryptedToken {
  tokenCiphertext: Uint8Array<ArrayBuffer>;
  tokenIv: Uint8Array<ArrayBuffer>;
  tokenAuthTag: Uint8Array<ArrayBuffer>;
  tokenKeyVersion: string;
}

export class ClusterNameTakenError extends Error {}

@Injectable()
export class ClustersRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async create(
    data: Omit<
      ClusterRecord,
      | 'createdAt'
      | 'updatedAt'
      | 'syncRequestedAt'
      | 'lastSyncStartedAt'
      | 'lastSyncFinishedAt'
      | 'lastSuccessfulSyncAt'
      | 'lastSyncStatus'
      | 'lastSyncError'
      | 'lastSyncDurationMs'
      | 'reportCount'
      | 'findingCount'
      | 'policyFingerprint'
      | 'sbomStatus'
      | 'sbomError'
      | 'sbomSyncedAt'
      | 'sbomReportCount'
      | 'secretStatus'
      | 'secretError'
      | 'secretSyncedAt'
      | 'secretReportCount'
      | 'configAuditStatus'
      | 'configAuditError'
      | 'configAuditSyncedAt'
      | 'configAuditReportCount'
    > &
      EncryptedToken,
  ): Promise<ClusterRecord> {
    try {
      return await this.prisma.cluster.create({ data, omit: PUBLIC_COLUMNS });
    } catch (error) {
      if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
        throw new ClusterNameTakenError();
      }
      throw error;
    }
  }

  findById(id: string): Promise<ClusterRecord | null> {
    return this.prisma.cluster.findUnique({ where: { id }, omit: PUBLIC_COLUMNS });
  }

  async list(query: ClusterListQuery): Promise<{ items: ClusterRecord[]; total: number }> {
    const where: Prisma.ClusterWhereInput = {
      ...(query.enabled !== undefined ? { enabled: query.enabled } : {}),
      ...(query.q
        ? {
            OR: [
              { name: { contains: query.q, mode: 'insensitive' } },
              { displayName: { contains: query.q, mode: 'insensitive' } },
            ],
          }
        : {}),
    };
    const { field, direction } = parseSort(query.sort);
    const [items, total] = await this.prisma.$transaction([
      this.prisma.cluster.findMany({
        where,
        omit: PUBLIC_COLUMNS,
        orderBy: [
          field === 'lastSuccessfulSyncAt'
            ? { lastSuccessfulSyncAt: { sort: direction, nulls: 'last' } }
            : { [field]: direction },
          { id: 'asc' },
        ],
        skip: (query.page - 1) * query.pageSize,
        take: query.pageSize,
      }),
      this.prisma.cluster.count({ where }),
    ]);
    return { items, total };
  }

  update(id: string, data: Prisma.ClusterUpdateInput): Promise<ClusterRecord> {
    return this.prisma.cluster.update({ where: { id }, data, omit: PUBLIC_COLUMNS });
  }

  /**
   * Deletes the cluster (its reports, snapshots, and grants cascade). Fleet-wide unique
   * counts included it: they are dropped, computed live until the collector rebuilds them.
   */
  async delete(id: string): Promise<void> {
    await this.prisma.$transaction([
      this.prisma.cluster.delete({ where: { id } }),
      this.prisma.dailyFleetStat.deleteMany(),
    ]);
  }

  async requestSync(id: string, now: Date): Promise<ClusterRecord> {
    return this.prisma.cluster.update({
      where: { id },
      data: { syncRequestedAt: now },
      omit: PUBLIC_COLUMNS,
    });
  }

  async listSyncRuns(
    clusterId: string,
    query: SyncRunListQuery,
  ): Promise<{ items: SyncRun[]; total: number }> {
    const { direction } = parseSort(query.sort);
    const [items, total] = await this.prisma.$transaction([
      this.prisma.syncRun.findMany({
        where: { clusterId },
        orderBy: [{ startedAt: direction }, { id: 'asc' }],
        skip: (query.page - 1) * query.pageSize,
        take: query.pageSize,
      }),
      this.prisma.syncRun.count({ where: { clusterId } }),
    ]);
    return { items, total };
  }

  createConnectionTest(id: string, clusterId: string): Promise<ConnectionTest> {
    return this.prisma.connectionTest.create({ data: { id, clusterId } });
  }

  findConnectionTest(clusterId: string, id: string): Promise<ConnectionTest | null> {
    return this.prisma.connectionTest.findFirst({ where: { id, clusterId } });
  }
}
