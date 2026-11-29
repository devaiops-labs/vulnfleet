import { Inject, Injectable } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service.js';

export interface ClusterMetricsRow {
  name: string;
  enabled: boolean;
  reportCount: number;
  findingCount: number;
  lastSuccessfulSyncAt: Date | null;
  lastSyncStatus: string | null;
}

@Injectable()
export class ClusterMetricsRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  list(): Promise<ClusterMetricsRow[]> {
    return this.prisma.cluster.findMany({
      select: {
        name: true,
        enabled: true,
        reportCount: true,
        findingCount: true,
        lastSuccessfulSyncAt: true,
        lastSyncStatus: true,
      },
      orderBy: { name: 'asc' },
    });
  }
}
