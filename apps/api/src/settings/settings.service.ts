import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import type { Request } from 'express';
import {
  DEFAULT_SEVERITIES,
  normalizeSeverities,
  SUPPRESSION_MAX_DAYS,
  type AdminVulnerabilitySettingsDto,
  type CreateSuppressionInput,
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
  SettingsRepository,
  SuppressionExistsError,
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
    expiresAt: record.expiresAt.toISOString(),
    description: record.description,
    active: record.expiresAt.getTime() > now.getTime(),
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
    const [row, activeSuppressions] = await Promise.all([
      this.settings.findSettings(),
      this.settings.countActiveSuppressions(now),
    ]);
    return {
      severities: normalizeSeverities(row?.severities ?? DEFAULT_SEVERITIES),
      activeSuppressions,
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
    try {
      const row = await this.settings.createSuppression({
        id: randomUUID(),
        vulnerabilityId: input.vulnerabilityId,
        expiresAt,
        description: input.description,
        createdById: context.principal.userId,
        createdBy: context.principal.label,
      });
      await this.record(context, 'suppression.created', 'suppression', row.id, {
        vulnerabilityId: row.vulnerabilityId,
        expiresAt: row.expiresAt.toISOString(),
        description: row.description,
      });
      return toSuppressionDto(row, now);
    } catch (error) {
      if (error instanceof SuppressionExistsError) {
        throw new ConflictException(
          `${input.vulnerabilityId} is already suppressed: edit its suppression instead`,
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
      expiresAt: row.expiresAt.toISOString(),
    });
  }

  private async require(id: string): Promise<SuppressionRecord> {
    const row = UUID.test(id) ? await this.settings.findSuppression(id) : null;
    if (!row) throw new NotFoundException('Suppression not found');
    return row;
  }

  private record(
    context: Context,
    action: Extract<AuditAction, `settings.${string}` | `suppression.${string}`>,
    targetType: string,
    targetId: string,
    details: Record<string, unknown>,
  ): Promise<void> {
    return this.audit.record({ ...context, action, targetType, targetId, details });
  }
}
