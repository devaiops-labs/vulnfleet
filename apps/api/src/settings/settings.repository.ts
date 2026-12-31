import { Inject, Injectable } from '@nestjs/common';
import type { Severity } from '@vulnfleet/shared';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export class SuppressionExistsError extends Error {
  constructor() {
    super('Suppression already exists');
    this.name = 'SuppressionExistsError';
  }
}

export interface SuppressionRecord {
  id: string;
  vulnerabilityId: string;
  clusterId: string | null;
  cluster: { name: string } | null;
  namespace: string | null;
  image: string | null;
  packageName: string | null;
  expiresAt: Date;
  description: string | null;
  createdAt: Date;
  createdBy: string | null;
  updatedAt: Date;
}

const SUPPRESSION_FIELDS = {
  id: true,
  vulnerabilityId: true,
  clusterId: true,
  cluster: { select: { name: true } },
  namespace: true,
  image: true,
  packageName: true,
  expiresAt: true,
  description: true,
  createdAt: true,
  createdBy: true,
  updatedAt: true,
} as const;

function uniqueViolation(error: unknown): boolean {
  return error instanceof Prisma.PrismaClientKnownRequestError
    ? error.code === 'P2002'
    : error instanceof Error && /vulnerability_suppressions_scope_key/.test(error.message);
}

export class NamespaceExclusionExistsError extends Error {
  constructor() {
    super('Namespace exclusion already exists');
    this.name = 'NamespaceExclusionExistsError';
  }
}

export interface NamespaceExclusionRecord {
  id: string;
  clusterId: string | null;
  namespace: string;
  description: string | null;
  createdAt: Date;
  createdBy: string | null;
  updatedAt: Date;
  cluster: { name: string } | null;
}

const EXCLUSION_FIELDS = {
  id: true,
  clusterId: true,
  namespace: true,
  description: true,
  createdAt: true,
  createdBy: true,
  updatedAt: true,
  cluster: { select: { name: true } },
} as const;

/** Vulnerability settings, suppressions, and namespace exclusions. */
@Injectable()
export class SettingsRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  findSettings(): Promise<{ severities: Severity[]; updatedAt: Date } | null> {
    return this.prisma.settings.findUnique({
      where: { id: 1 },
      select: { severities: true, updatedAt: true },
    });
  }

  updateSeverities(
    severities: Severity[],
    userId: string | null,
  ): Promise<{ severities: Severity[]; updatedAt: Date }> {
    return this.prisma.settings.upsert({
      where: { id: 1 },
      create: { id: 1, severities, updatedById: userId },
      update: { severities, updatedById: userId },
      select: { severities: true, updatedAt: true },
    });
  }

  countActiveSuppressions(now: Date): Promise<number> {
    return this.prisma.vulnerabilitySuppression.count({ where: { expiresAt: { gt: now } } });
  }

  async listSuppressions(filter: {
    status: 'all' | 'active' | 'expired';
    q?: string | undefined;
    now: Date;
  }): Promise<SuppressionRecord[]> {
    const where: Prisma.VulnerabilitySuppressionWhereInput = {};
    if (filter.status === 'active') where.expiresAt = { gt: filter.now };
    if (filter.status === 'expired') where.expiresAt = { lte: filter.now };
    if (filter.q) {
      where.OR = [
        { vulnerabilityId: { contains: filter.q, mode: 'insensitive' } },
        { description: { contains: filter.q, mode: 'insensitive' } },
        { namespace: { contains: filter.q, mode: 'insensitive' } },
        { image: { contains: filter.q, mode: 'insensitive' } },
        { packageName: { contains: filter.q, mode: 'insensitive' } },
        { cluster: { name: { contains: filter.q, mode: 'insensitive' } } },
      ];
    }
    return this.prisma.vulnerabilitySuppression.findMany({
      where,
      select: SUPPRESSION_FIELDS,
      orderBy: [{ expiresAt: 'asc' }, { vulnerabilityId: 'asc' }],
    });
  }

  findSuppression(id: string): Promise<SuppressionRecord | null> {
    return this.prisma.vulnerabilitySuppression.findUnique({
      where: { id },
      select: SUPPRESSION_FIELDS,
    });
  }

  async createSuppression(data: {
    id: string;
    vulnerabilityId: string;
    clusterId: string | null;
    namespace: string | null;
    image: string | null;
    packageName: string | null;
    expiresAt: Date;
    description: string | null;
    createdById: string | null;
    createdBy: string;
  }): Promise<SuppressionRecord> {
    try {
      return await this.prisma.vulnerabilitySuppression.create({
        data: { ...data, updatedById: data.createdById },
        select: SUPPRESSION_FIELDS,
      });
    } catch (error) {
      if (uniqueViolation(error)) throw new SuppressionExistsError();
      throw error;
    }
  }

  updateSuppression(
    id: string,
    data: { expiresAt?: Date; description?: string | null },
    userId: string | null,
  ): Promise<SuppressionRecord> {
    return this.prisma.vulnerabilitySuppression.update({
      where: { id },
      data: { ...data, updatedById: userId },
      select: SUPPRESSION_FIELDS,
    });
  }

  async deleteSuppression(id: string): Promise<void> {
    await this.prisma.vulnerabilitySuppression.delete({ where: { id } });
  }

  countNamespaceExclusions(): Promise<number> {
    return this.prisma.namespaceExclusion.count();
  }

  listNamespaceExclusions(filter: { q?: string | undefined }): Promise<NamespaceExclusionRecord[]> {
    const where: Prisma.NamespaceExclusionWhereInput = {};
    if (filter.q) {
      where.OR = [
        { namespace: { contains: filter.q, mode: 'insensitive' } },
        { description: { contains: filter.q, mode: 'insensitive' } },
        { cluster: { name: { contains: filter.q, mode: 'insensitive' } } },
      ];
    }
    return this.prisma.namespaceExclusion.findMany({
      where,
      select: EXCLUSION_FIELDS,
      orderBy: [{ namespace: 'asc' }, { createdAt: 'asc' }],
    });
  }

  findNamespaceExclusion(id: string): Promise<NamespaceExclusionRecord | null> {
    return this.prisma.namespaceExclusion.findUnique({ where: { id }, select: EXCLUSION_FIELDS });
  }

  async clusterExists(id: string): Promise<boolean> {
    return (await this.prisma.cluster.count({ where: { id } })) > 0;
  }

  async createNamespaceExclusion(data: {
    id: string;
    clusterId: string | null;
    namespace: string;
    description: string | null;
    createdById: string | null;
    createdBy: string;
  }): Promise<NamespaceExclusionRecord> {
    try {
      return await this.prisma.namespaceExclusion.create({
        data: { ...data, updatedById: data.createdById },
        select: EXCLUSION_FIELDS,
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError
          ? error.code === 'P2002'
          : error instanceof Error &&
            /namespace_exclusions_clusterId_namespace_key/.test(error.message)
      ) {
        throw new NamespaceExclusionExistsError();
      }
      throw error;
    }
  }

  updateNamespaceExclusion(
    id: string,
    data: { description: string | null },
    userId: string | null,
  ): Promise<NamespaceExclusionRecord> {
    return this.prisma.namespaceExclusion.update({
      where: { id },
      data: { ...data, updatedById: userId },
      select: EXCLUSION_FIELDS,
    });
  }

  async deleteNamespaceExclusion(id: string): Promise<void> {
    await this.prisma.namespaceExclusion.delete({ where: { id } });
  }
}
