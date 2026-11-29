import { Controller, Get, Inject, Query } from '@nestjs/common';
import { ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import {
  auditEventListQuerySchema,
  auditEventListSchema,
  type AuditEventDto,
  type AuditEventListQuery,
  type Paginated,
} from '@vulnfleet/shared';
import { PlatformAdminOnly } from '../auth/auth.decorators.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { AuditRepository } from './audit.repository.js';

@ApiTags('admin: audit')
@PlatformAdminOnly()
@Controller('admin/audit-events')
export class AuditController {
  constructor(@Inject(AuditRepository) private readonly audit: AuditRepository) {}

  @Get()
  @ApiOperation({ summary: 'Audit log, newest first' })
  @ApiResponse({ status: 200, schema: openApiSchema(auditEventListSchema) })
  async list(
    @Query(zod(auditEventListQuerySchema)) query: AuditEventListQuery,
  ): Promise<Paginated<AuditEventDto>> {
    const { items, total } = await this.audit.list(query);
    return {
      items: items.map((event) => ({
        id: event.id.toString(),
        occurredAt: event.occurredAt.toISOString(),
        actorUserId: event.actorUserId,
        actorLabel: event.actorLabel,
        action: event.action,
        targetType: event.targetType,
        targetId: event.targetId,
        details:
          event.details && typeof event.details === 'object' && !Array.isArray(event.details)
            ? (event.details as Record<string, unknown>)
            : null,
        ipAddress: event.ipAddress,
      })),
      page: query.page,
      pageSize: query.pageSize,
      total,
    };
  }
}
