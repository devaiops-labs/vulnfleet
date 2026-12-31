import { Inject, Injectable } from '@nestjs/common';
import type { Request } from 'express';
import type { Actor } from '../auth/principal.js';
import { AuditRepository } from './audit.repository.js';

export type AuditAction =
  | 'cluster.created'
  | 'cluster.updated'
  | 'cluster.deleted'
  | 'cluster.token_replaced'
  | 'cluster.sync_requested'
  | 'cluster.connection_test_requested'
  | 'findings.exported'
  | 'sbom.exported'
  | 'sbom.downloaded'
  | 'secrets.exported'
  | 'config_audit.exported'
  | 'user.login'
  | 'user.login_failed'
  | 'user.logout'
  | 'user.created'
  | 'user.updated'
  | 'user.password_changed'
  | 'user.password_reset'
  | 'group.created'
  | 'group.updated'
  | 'group.deleted'
  | 'group.member_added'
  | 'group.member_removed'
  | 'grant.created'
  | 'grant.deleted'
  | 'branding.updated'
  | 'branding.asset_uploaded'
  | 'branding.asset_removed'
  | 'branding.reset'
  | 'settings.updated'
  | 'suppression.created'
  | 'suppression.updated'
  | 'suppression.deleted'
  | 'namespace_exclusion.created'
  | 'namespace_exclusion.updated'
  | 'namespace_exclusion.deleted'
  | 'email_settings.updated'
  | 'email_settings.deleted'
  | 'email_settings.tested'
  | 'report.emailed'
  | 'report.downloaded'
  | 'sso.imported'
  | 'sso.updated'
  | 'sso.deleted'
  | 'api_token.created'
  | 'api_token.deleted';

/** Keys that must never be written to the audit log, at any depth. */
const FORBIDDEN_KEYS = /token|secret|password|ciphertext|authorization|cookie/i;

function scrub(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(scrub);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([key, inner]) => [
        key,
        FORBIDDEN_KEYS.test(key) ? '[REDACTED]' : scrub(inner),
      ]),
    );
  }
  return value;
}

@Injectable()
export class AuditService {
  constructor(@Inject(AuditRepository) private readonly repository: AuditRepository) {}

  async record(input: {
    /** A principal, or SYSTEM_ACTOR / ANONYMOUS_ACTOR. */
    principal: Actor;
    action: AuditAction;
    targetType?: string;
    targetId?: string;
    details?: Record<string, unknown>;
    request?: Request;
  }): Promise<void> {
    await this.repository.insert({
      actorUserId: input.principal.userId,
      actorLabel: input.principal.label,
      action: input.action,
      targetType: input.targetType ?? null,
      targetId: input.targetId ?? null,
      details: input.details ? (scrub(input.details) as Record<string, unknown>) : null,
      ipAddress: input.request?.ip ?? null,
      userAgent: input.request?.header('user-agent')?.slice(0, 512) ?? null,
    });
  }
}
