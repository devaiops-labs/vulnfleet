import { Inject, Injectable } from '@nestjs/common';
import { DEFAULT_SEVERITIES } from '@vulnfleet/shared';
import { PrismaService } from '../prisma/prisma.service.js';
import { buildPolicy, type VulnerabilityPolicy } from './vulnerability-policy.js';

/** Reads the current vulnerability policy. Used by the api and the collector. */
@Injectable()
export class PolicyRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async current(now = new Date()): Promise<VulnerabilityPolicy> {
    const [settings, suppressions, exclusions] = await Promise.all([
      this.prisma.settings.findUnique({ where: { id: 1 }, select: { severities: true } }),
      this.prisma.vulnerabilitySuppression.findMany({
        where: { expiresAt: { gt: now } },
        select: {
          vulnerabilityId: true,
          expiresAt: true,
          clusterId: true,
          namespace: true,
          image: true,
          packageName: true,
        },
      }),
      this.prisma.namespaceExclusion.findMany({ select: { clusterId: true, namespace: true } }),
    ]);
    return buildPolicy(settings?.severities ?? DEFAULT_SEVERITIES, suppressions, now, exclusions);
  }

  /** Clusters whose stored data does not reflect the policy with this fingerprint. */
  pendingClusters(fingerprint: string): Promise<{ id: string; name: string }[]> {
    return this.prisma.cluster.findMany({
      where: { OR: [{ policyFingerprint: null }, { policyFingerprint: { not: fingerprint } }] },
      select: { id: true, name: true },
      orderBy: { name: 'asc' },
    });
  }
}
