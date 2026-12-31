import { Inject, Injectable } from '@nestjs/common';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export class ApiTokenNameTakenError extends Error {
  constructor() {
    super('API token name already in use');
    this.name = 'ApiTokenNameTakenError';
  }
}

export interface ApiTokenRecord {
  id: string;
  name: string;
  description: string | null;
  tokenHint: string;
  allClusters: boolean;
  expiresAt: Date;
  lastUsedAt: Date | null;
  createdAt: Date;
  createdBy: string | null;
  groups: { group: { id: string; name: string } }[];
}

/** Never selects tokenHash: nothing outside findByHash() needs it. */
const FIELDS = {
  id: true,
  name: true,
  description: true,
  tokenHint: true,
  allClusters: true,
  expiresAt: true,
  lastUsedAt: true,
  createdAt: true,
  createdBy: true,
  groups: {
    select: { group: { select: { id: true, name: true } } },
    orderBy: { group: { name: 'asc' } },
  },
} as const satisfies Prisma.ApiTokenSelect;

@Injectable()
export class ApiTokensRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  findByHash(tokenHash: string) {
    return this.prisma.apiToken.findUnique({
      where: { tokenHash },
      select: { id: true, name: true, allClusters: true, expiresAt: true, lastUsedAt: true },
    });
  }

  /** updateMany: the token may have been deleted since it was read. */
  async touch(id: string, now: Date): Promise<void> {
    await this.prisma.apiToken.updateMany({ where: { id }, data: { lastUsedAt: now } });
  }

  list(): Promise<ApiTokenRecord[]> {
    return this.prisma.apiToken.findMany({ select: FIELDS, orderBy: { createdAt: 'desc' } });
  }

  find(id: string): Promise<ApiTokenRecord | null> {
    return this.prisma.apiToken.findUnique({ where: { id }, select: FIELDS });
  }

  countGroups(ids: readonly string[]): Promise<number> {
    return this.prisma.group.count({ where: { id: { in: [...ids] } } });
  }

  async create(data: {
    id: string;
    name: string;
    description: string | null;
    tokenHash: string;
    tokenHint: string;
    allClusters: boolean;
    expiresAt: Date;
    createdById: string | null;
    createdBy: string;
    groupIds: readonly string[];
  }): Promise<ApiTokenRecord> {
    const { groupIds, ...fields } = data;
    try {
      return await this.prisma.apiToken.create({
        data: { ...fields, groups: { create: groupIds.map((groupId) => ({ groupId })) } },
        select: FIELDS,
      });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError
          ? error.code === 'P2002'
          : error instanceof Error && /api_tokens_name_key/.test(error.message)
      ) {
        throw new ApiTokenNameTakenError();
      }
      throw error;
    }
  }

  async delete(id: string): Promise<void> {
    await this.prisma.apiToken.delete({ where: { id } });
  }
}
