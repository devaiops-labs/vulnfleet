import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import type { Request } from 'express';
import {
  API_TOKEN_MAX_DAYS,
  API_TOKEN_PREFIX,
  type ApiTokenDto,
  type ApiTokenListDto,
  type CreateApiTokenData,
  type CreatedApiTokenDto,
} from '@vulnfleet/shared';
import { AuditService } from '../audit/audit.service.js';
import type { Principal } from '../auth/principal.js';
import { hashToken, newOpaqueToken } from '../auth/tokens.js';
import { ValidationFailedException } from '../common/zod-validation.js';
import {
  ApiTokenNameTakenError,
  ApiTokensRepository,
  type ApiTokenRecord,
} from './api-tokens.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DAY_MS = 86_400_000;
/** Characters of the token kept in clear (prefix included): 4 of 43 random ones. */
const HINT_LENGTH = API_TOKEN_PREFIX.length + 4;

interface Context {
  principal: Principal;
  request: Request;
}

function toDto(row: ApiTokenRecord, now: Date): ApiTokenDto {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    hint: row.tokenHint,
    allClusters: row.allClusters,
    groups: row.groups.map(({ group }) => group),
    active: row.expiresAt.getTime() > now.getTime(),
    expiresAt: row.expiresAt.toISOString(),
    lastUsedAt: row.lastUsedAt?.toISOString() ?? null,
    createdAt: row.createdAt.toISOString(),
    createdBy: row.createdBy,
  };
}

/** API tokens, managed by platform admins (docs/adr/0026). */
@Injectable()
export class ApiTokensService {
  constructor(
    @Inject(ApiTokensRepository) private readonly tokens: ApiTokensRepository,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  async list(now = new Date()): Promise<ApiTokenListDto> {
    return { items: (await this.tokens.list()).map((row) => toDto(row, now)) };
  }

  /** The only time the token leaves the server: the database keeps its hash. */
  async create(
    input: CreateApiTokenData,
    context: Context,
    now = new Date(),
  ): Promise<CreatedApiTokenDto> {
    const expiresAt = new Date(input.expiresAt);
    if (expiresAt.getTime() <= now.getTime()) {
      throw new ValidationFailedException([
        { path: 'expiresAt', message: 'Must be in the future' },
      ]);
    }
    if (expiresAt.getTime() > now.getTime() + API_TOKEN_MAX_DAYS * DAY_MS) {
      throw new ValidationFailedException([
        {
          path: 'expiresAt',
          message: `Must be at most ${String(API_TOKEN_MAX_DAYS)} days from now`,
        },
      ]);
    }
    const groupIds = [...new Set(input.groupIds)];
    if ((await this.tokens.countGroups(groupIds)) !== groupIds.length) {
      throw new ValidationFailedException([{ path: 'groupIds', message: 'Unknown group' }]);
    }
    const token = `${API_TOKEN_PREFIX}${newOpaqueToken()}`;
    let row: ApiTokenRecord;
    try {
      row = await this.tokens.create({
        id: randomUUID(),
        name: input.name,
        description: input.description,
        tokenHash: hashToken(token),
        tokenHint: token.slice(0, HINT_LENGTH),
        allClusters: input.allClusters,
        expiresAt,
        createdById: context.principal.userId,
        createdBy: context.principal.label,
        groupIds,
      });
    } catch (error) {
      if (error instanceof ApiTokenNameTakenError) {
        throw new ConflictException(`An API token named "${input.name}" already exists`);
      }
      throw error;
    }
    await this.record(context, 'api_token.created', row);
    return { ...toDto(row, now), token };
  }

  async delete(id: string, context: Context): Promise<void> {
    const row = UUID.test(id) ? await this.tokens.find(id) : null;
    if (!row) throw new NotFoundException('API token not found');
    await this.tokens.delete(id);
    await this.record(context, 'api_token.deleted', row);
  }

  private record(
    context: Context,
    action: 'api_token.created' | 'api_token.deleted',
    row: ApiTokenRecord,
  ): Promise<void> {
    return this.audit.record({
      ...context,
      action,
      targetType: 'api_token',
      targetId: row.id,
      details: {
        name: row.name,
        allClusters: row.allClusters,
        groups: row.groups.map(({ group }) => group.name),
        expiresAt: row.expiresAt.toISOString(),
      },
    });
  }
}
