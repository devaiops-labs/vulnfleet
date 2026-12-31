import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import type { Request } from 'express';
import {
  DEFAULT_SEVERITIES,
  normalizeSeverities,
  SUPPRESSION_MAX_DAYS,
  type AdminVulnerabilitySettingsDto,
  type CreateNamespaceExclusionInput,
  type CreateSuppressionInput,
  type NamespaceExclusionDto,
  type NamespaceExclusionListDto,
  type NamespaceExclusionListQuery,
  type UpdateNamespaceExclusionInput,
  type SuppressionDto,
  type SuppressionListDto,
  type SuppressionListQuery,
  type UpdateSuppressionInput,
  type UpdateVulnerabilitySettingsInput,
  type VulnerabilitySettingsDto,
} from '@vulnfleet/shared';
import { AuditService, type AuditAction } from '../audit/audit.service.js';
import type { Principal } from '../auth/principal.js';
import { ValidationFailedException } from '../common/zod-validation.js';
import { PolicyRepository } from './policy.repository.js';
import {
  NamespaceExclusionExistsError,
  SettingsRepository,
  SuppressionExistsError,
  type NamespaceExclusionRecord,
  type SuppressionRecord,
} from './settings.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DAY_MS = 86_400_000;

interface Context {
  principal: Principal;
  request: Request;
}

export function toSuppressionDto(record: SuppressionRecord, now: Date): SuppressionDto {
  return {
    id: record.id,
    vulnerabilityId: record.vulnerabilityId,
    clusterId: record.clusterId,
    clusterName: record.cluster?.name ?? null,
    namespace: record.namespace,
    image: record.image,
    packageName: record.packageName,
    expiresAt: record.expiresAt.toISOString(),
    description: record.description,
    active: record.expiresAt.getTime() > now.getTime(),
    createdAt: record.createdAt.toISOString(),
    createdBy: record.createdBy,
    updatedAt: record.updatedAt.toISOString(),
  };
}

/** Scope of a suppression in audit records; null is "any". */
function scopeOf(row: SuppressionRecord) {
  return {
    cluster: row.cluster?.name ?? null,
    namespace: row.namespace,
    image: row.image,
    package: row.packageName,
  };
}

export function toNamespaceExclusionDto(record: NamespaceExclusionRecord): NamespaceExclusionDto {
  return {
    id: record.id,
    clusterId: record.clusterId,
    clusterName: record.cluster?.name ?? null,
    namespace: record.namespace,
    description: record.description,
    createdAt: record.createdAt.toISOString(),
    createdBy: record.createdBy,
    updatedAt: record.updatedAt.toISOString(),
  };
}

/** An expiry must be in the future and at most SUPPRESSION_MAX_DAYS away. */
function validExpiry(value: string, now: Date): Date {
  const expiresAt = new Date(value);
  if (expiresAt.getTime() <= now.getTime()) {
    throw new ValidationFailedException([{ path: 'expiresAt', message: 'Must be in the future' }]);
  }
  if (expiresAt.getTime() > now.getTime() + SUPPRESSION_MAX_DAYS * DAY_MS) {
    throw new ValidationFailedException([
      {
        path: 'expiresAt',
        message: `Must be at most ${String(SUPPRESSION_MAX_DAYS)} days from now`,
      },
    ]);
  }
  return expiresAt;
}

/**
 * Vulnerability settings (counted severities) and suppressions (docs/adr/0015). Changes
 * are stored here; the collector applies them to the stored data within a tick.
 */
@Injectable()
export class SettingsService {
  constructor(
    @Inject(SettingsRepository) private readonly settings: SettingsRepository,
    @Inject(PolicyRepository) private readonly policies: PolicyRepository,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  async vulnerabilitySettings(now = new Date()): Promise<VulnerabilitySettingsDto> {
    const [row, activeSuppressions, namespaceExclusions] = await Promise.all([
      this.settings.findSettings(),
      this.settings.countActiveSuppressions(now),
      this.settings.countNamespaceExclusions(),
    ]);
    return {
      severities: normalizeSeverities(row?.severities ?? DEFAULT_SEVERITIES),
      activeSuppressions,
      namespaceExclusions,
      updatedAt: row?.updatedAt.toISOString() ?? null,
    };
  }

  async adminVulnerabilitySettings(): Promise<AdminVulnerabilitySettingsDto> {
    const [settings, policy] = await Promise.all([
      this.vulnerabilitySettings(),
      this.policies.current(),
    ]);
    const pending = await this.policies.pendingClusters(policy.fingerprint);
    return { ...settings, pendingClusters: pending.length };
  }

  async updateVulnerabilitySettings(
    input: UpdateVulnerabilitySettingsInput,
    context: Context,
  ): Promise<AdminVulnerabilitySettingsDto> {
    const before = await this.vulnerabilitySettings();
    await this.settings.updateSeverities(input.severities, context.principal.userId);
    await this.record(context, 'settings.updated', 'settings', 'vulnerabilities', {
      severities: { from: before.severities, to: input.severities },
    });
    return this.adminVulnerabilitySettings();
  }

  async listSuppressions(
    query: SuppressionListQuery,
    now = new Date(),
  ): Promise<SuppressionListDto> {
    const rows = await this.settings.listSuppressions({ ...query, now });
    return { items: rows.map((row) => toSuppressionDto(row, now)) };
  }

  async createSuppression(
    input: CreateSuppressionInput,
    context: Context,
    now = new Date(),
  ): Promise<SuppressionDto> {
    const expiresAt = validExpiry(input.expiresAt, now);
    if (input.clusterId !== null && !(await this.settings.clusterExists(input.clusterId))) {
      throw new ValidationFailedException([{ path: 'clusterId', message: 'Unknown cluster' }]);
    }
    try {
      const row = await this.settings.createSuppression({
        id: randomUUID(),
        vulnerabilityId: input.vulnerabilityId,
        clusterId: input.clusterId,
        namespace: input.namespace,
        image: input.image,
        packageName: input.packageName,
        expiresAt,
        description: input.description,
        createdById: context.principal.userId,
        createdBy: context.principal.label,
      });
      await this.record(context, 'suppression.created', 'suppression', row.id, {
        vulnerabilityId: row.vulnerabilityId,
        scope: scopeOf(row),
        expiresAt: row.expiresAt.toISOString(),
        description: row.description,
      });
      return toSuppressionDto(row, now);
    } catch (error) {
      if (error instanceof SuppressionExistsError) {
        throw new ConflictException(
          `${input.vulnerabilityId} is already suppressed with this scope: edit its suppression instead`,
        );
      }
      throw error;
    }
  }

  async updateSuppression(
    id: string,
    input: UpdateSuppressionInput,
    context: Context,
    now = new Date(),
  ): Promise<SuppressionDto> {
    const before = await this.require(id);
    const data: { expiresAt?: Date; description?: string | null } = {};
    if (input.expiresAt !== undefined) data.expiresAt = validExpiry(input.expiresAt, now);
    if (input.description !== undefined) data.description = input.description;
    const row = await this.settings.updateSuppression(id, data, context.principal.userId);
    await this.record(context, 'suppression.updated', 'suppression', id, {
      vulnerabilityId: row.vulnerabilityId,
      scope: scopeOf(row),
      changes: {
        ...(data.expiresAt
          ? { expiresAt: { from: before.expiresAt.toISOString(), to: row.expiresAt.toISOString() } }
          : {}),
        ...(data.description !== undefined
          ? { description: { from: before.description, to: row.description } }
          : {}),
      },
    });
    return toSuppressionDto(row, now);
  }

  async deleteSuppression(id: string, context: Context): Promise<void> {
    const row = await this.require(id);
    await this.settings.deleteSuppression(id);
    await this.record(context, 'suppression.deleted', 'suppression', id, {
      vulnerabilityId: row.vulnerabilityId,
      scope: scopeOf(row),
      expiresAt: row.expiresAt.toISOString(),
    });
  }

  async listNamespaceExclusions(
    query: NamespaceExclusionListQuery,
  ): Promise<NamespaceExclusionListDto> {
    const rows = await this.settings.listNamespaceExclusions(query);
    return { items: rows.map(toNamespaceExclusionDto) };
  }

  async createNamespaceExclusion(
    input: CreateNamespaceExclusionInput,
    context: Context,
  ): Promise<NamespaceExclusionDto> {
    if (input.clusterId !== null && !(await this.settings.clusterExists(input.clusterId))) {
      throw new ValidationFailedException([{ path: 'clusterId', message: 'Unknown cluster' }]);
    }
    try {
      const row = await this.settings.createNamespaceExclusion({
        id: randomUUID(),
        clusterId: input.clusterId,
        namespace: input.namespace,
        description: input.description,
        createdById: context.principal.userId,
        createdBy: context.principal.label,
      });
      await this.record(context, 'namespace_exclusion.created', 'namespace_exclusion', row.id, {
        clusterId: row.clusterId,
        cluster: row.cluster?.name ?? null,
        namespace: row.namespace,
        description: row.description,
      });
      return toNamespaceExclusionDto(row);
    } catch (error) {
      if (error instanceof NamespaceExclusionExistsError) {
        throw new ConflictException(
          input.clusterId === null
            ? `${input.namespace} is already excluded in every cluster`
            : `${input.namespace} is already excluded in this cluster`,
        );
      }
      throw error;
    }
  }

  async updateNamespaceExclusion(
    id: string,
    input: UpdateNamespaceExclusionInput,
    context: Context,
  ): Promise<NamespaceExclusionDto> {
    const before = await this.requireExclusion(id);
    const row = await this.settings.updateNamespaceExclusion(
      id,
      { description: input.description },
      context.principal.userId,
    );
    await this.record(context, 'namespace_exclusion.updated', 'namespace_exclusion', id, {
      cluster: row.cluster?.name ?? null,
      namespace: row.namespace,
      changes: { description: { from: before.description, to: row.description } },
    });
    return toNamespaceExclusionDto(row);
  }

  async deleteNamespaceExclusion(id: string, context: Context): Promise<void> {
    const row = await this.requireExclusion(id);
    await this.settings.deleteNamespaceExclusion(id);
    await this.record(context, 'namespace_exclusion.deleted', 'namespace_exclusion', id, {
      clusterId: row.clusterId,
      cluster: row.cluster?.name ?? null,
      namespace: row.namespace,
    });
  }

  private async requireExclusion(id: string): Promise<NamespaceExclusionRecord> {
    const row = UUID.test(id) ? await this.settings.findNamespaceExclusion(id) : null;
    if (!row) throw new NotFoundException('Namespace exclusion not found');
    return row;
  }

  private async require(id: string): Promise<SuppressionRecord> {
    const row = UUID.test(id) ? await this.settings.findSuppression(id) : null;
    if (!row) throw new NotFoundException('Suppression not found');
    return row;
  }

  private record(
    context: Context,
    action: Extract<
      AuditAction,
      `settings.${string}` | `suppression.${string}` | `namespace_exclusion.${string}`
    >,
    targetType: string,
    targetId: string,
    details: Record<string, unknown>,
  ): Promise<void> {
    return this.audit.record({ ...context, action, targetType, targetId, details });
  }
}
