import { Inject, Injectable } from '@nestjs/common';
import { parseSort, type GroupListQuery } from '@vulnfleet/shared';
import type { Grant as ScopeGrant } from '../access/access-scope.js';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export class GroupNameTakenError extends Error {
  constructor() {
    super('Group name already exists');
    this.name = 'GroupNameTakenError';
  }
}
export class GrantExistsError extends Error {
  constructor() {
    super('Grant already exists');
    this.name = 'GrantExistsError';
  }
}

function uniqueViolation(error: unknown, index?: string): boolean {
  if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') return true;
  const text = error instanceof Error ? error.message : '';
  return index !== undefined && text.includes(index);
}

const groupWithCounts = {
  _count: { select: { members: true, grants: true } },
} as const;

export type GroupWithCounts = Prisma.GroupGetPayload<{ include: typeof groupWithCounts }>;

const groupDetail = {
  ...groupWithCounts,
  members: {
    include: { user: true },
    orderBy: { user: { username: 'asc' } },
  },
  grants: {
    include: { cluster: { select: { name: true, displayName: true } } },
    orderBy: [{ cluster: { name: 'asc' } }, { namespace: { sort: 'asc', nulls: 'first' } }],
  },
} as const satisfies Prisma.GroupInclude;

export type GroupDetail = Prisma.GroupGetPayload<{ include: typeof groupDetail }>;

@Injectable()
export class GroupsRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async list(query: GroupListQuery): Promise<{ items: GroupWithCounts[]; total: number }> {
    const where: Prisma.GroupWhereInput = query.search
      ? {
          OR: [
            { name: { contains: query.search, mode: 'insensitive' } },
            { description: { contains: query.search, mode: 'insensitive' } },
          ],
        }
      : {};
    const { field, direction } = parseSort(query.sort);
    const [items, total] = await this.prisma.$transaction([
      this.prisma.group.findMany({
        where,
        include: groupWithCounts,
        orderBy: [{ [field === 'createdAt' ? 'createdAt' : 'name']: direction }, { id: 'asc' }],
        skip: (query.page - 1) * query.pageSize,
        take: query.pageSize,
      }),
      this.prisma.group.count({ where }),
    ]);
    return { items, total };
  }

  findDetail(id: string): Promise<GroupDetail | null> {
    return this.prisma.group.findUnique({ where: { id }, include: groupDetail });
  }

  async create(data: { id: string; name: string; description: string | null }) {
    try {
      return await this.prisma.group.create({ data, include: groupWithCounts });
    } catch (error) {
      if (uniqueViolation(error, 'groups_name_key')) throw new GroupNameTakenError();
      throw error;
    }
  }

  async update(
    id: string,
    data: { name?: string | undefined; description?: string | null | undefined },
  ) {
    try {
      return await this.prisma.group.update({
        where: { id },
        data: {
          ...(data.name !== undefined ? { name: data.name } : {}),
          ...(data.description !== undefined ? { description: data.description } : {}),
        },
        include: groupWithCounts,
      });
    } catch (error) {
      if (uniqueViolation(error, 'groups_name_key')) throw new GroupNameTakenError();
      throw error;
    }
  }

  async delete(id: string): Promise<void> {
    await this.prisma.group.delete({ where: { id } });
  }

  /** Adds a member; returns false when the user already was one. */
  async addMember(groupId: string, userId: string, addedById: string | null): Promise<boolean> {
    const rows = await this.prisma.$executeRaw`
      INSERT INTO group_members ("groupId", "userId", "addedById")
      VALUES (${groupId}::uuid, ${userId}::uuid, ${addedById}::uuid)
      ON CONFLICT DO NOTHING`;
    return rows > 0;
  }

  async removeMember(groupId: string, userId: string): Promise<boolean> {
    const result = await this.prisma.groupMember.deleteMany({ where: { groupId, userId } });
    return result.count > 0;
  }

  async createGrant(data: {
    id: string;
    groupId: string;
    clusterId: string;
    namespace: string | null;
    createdById: string | null;
  }) {
    try {
      return await this.prisma.grant.create({
        data,
        include: { cluster: { select: { name: true, displayName: true } } },
      });
    } catch (error) {
      if (uniqueViolation(error, 'grants_group_cluster_namespace_key')) {
        throw new GrantExistsError();
      }
      throw error;
    }
  }

  findGrant(groupId: string, grantId: string) {
    return this.prisma.grant.findFirst({
      where: { id: grantId, groupId },
      include: { cluster: { select: { name: true } } },
    });
  }

  async deleteGrant(grantId: string): Promise<void> {
    await this.prisma.grant.deleteMany({ where: { id: grantId } });
  }

  /** The union of the grants of every group the user belongs to (same as AccessScope). */
  async grantsForUser(userId: string): Promise<ScopeGrant[]> {
    return this.prisma.grant.findMany({
      where: { group: { members: { some: { userId } } } },
      select: { clusterId: true, namespace: true },
      distinct: ['clusterId', 'namespace'],
    });
  }

  groupsOfUser(userId: string) {
    return this.prisma.group.findMany({
      where: { members: { some: { userId } } },
      select: { id: true, name: true },
      orderBy: { name: 'asc' },
    });
  }

  clusterNames(ids: readonly string[]) {
    return this.prisma.cluster.findMany({
      where: { id: { in: [...ids] } },
      select: { id: true, name: true, displayName: true },
    });
  }

  clusterExists(id: string): Promise<boolean> {
    return this.prisma.cluster.count({ where: { id } }).then((count) => count > 0);
  }

  userExists(id: string): Promise<boolean> {
    return this.prisma.user.count({ where: { id } }).then((count) => count > 0);
  }
}
