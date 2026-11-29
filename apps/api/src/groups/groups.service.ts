import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import type { Request } from 'express';
import type {
  CreateGrantInput,
  CreateGroupInput,
  GrantDto,
  GroupDetailDto,
  GroupDto,
  GroupListQuery,
  Paginated,
  UpdateGroupInput,
  UserAccessDto,
} from '@vulnfleet/shared';
import { scopeFromGrants } from '../access/access-scope.js';
import { AuditService } from '../audit/audit.service.js';
import type { Principal } from '../auth/principal.js';
import { ValidationFailedException } from '../common/zod-validation.js';
import { UsersRepository } from '../users/users.repository.js';
import {
  GrantExistsError,
  GroupNameTakenError,
  GroupsRepository,
  type GroupDetail,
  type GroupWithCounts,
} from './groups.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface Context {
  principal: Principal;
  request: Request;
}

function toGroupDto(group: GroupWithCounts): GroupDto {
  return {
    id: group.id,
    name: group.name,
    description: group.description,
    memberCount: group._count.members,
    grantCount: group._count.grants,
    createdAt: group.createdAt.toISOString(),
    updatedAt: group.updatedAt.toISOString(),
  };
}

function toGrantDto(grant: {
  id: string;
  clusterId: string;
  namespace: string | null;
  createdAt: Date;
  cluster: { name: string; displayName: string };
}): GrantDto {
  return {
    id: grant.id,
    clusterId: grant.clusterId,
    clusterName: grant.cluster.name,
    clusterDisplayName: grant.cluster.displayName,
    namespace: grant.namespace,
    createdAt: grant.createdAt.toISOString(),
  };
}

function toDetailDto(group: GroupDetail): GroupDetailDto {
  return {
    ...toGroupDto(group),
    members: group.members.map((member) => ({
      userId: member.userId,
      username: member.user.username,
      displayName: member.user.displayName,
      provider: member.user.provider === 'LOCAL' ? 'local' : 'oidc',
      disabled: member.user.disabled,
      addedAt: member.addedAt.toISOString(),
    })),
    grants: group.grants.map(toGrantDto),
  };
}

const grantLabel = (clusterName: string, namespace: string | null) =>
  namespace === null ? `${clusterName} (whole cluster)` : `${clusterName}/${namespace}`;

/**
 * Groups, their members, and their grants. A user's access is the union of the grants
 * of their groups, resolved on every request, so changes apply at the next request.
 */
@Injectable()
export class GroupsService {
  constructor(
    @Inject(GroupsRepository) private readonly groups: GroupsRepository,
    @Inject(UsersRepository) private readonly users: UsersRepository,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  async list(query: GroupListQuery): Promise<Paginated<GroupDto>> {
    const { items, total } = await this.groups.list(query);
    return { items: items.map(toGroupDto), page: query.page, pageSize: query.pageSize, total };
  }

  async get(id: string): Promise<GroupDetailDto> {
    return toDetailDto(await this.require(id));
  }

  async create(input: CreateGroupInput, context: Context): Promise<GroupDto> {
    try {
      const group = await this.groups.create({ id: randomUUID(), ...input });
      await this.record(context, 'group.created', group.id, { name: group.name });
      return toGroupDto(group);
    } catch (error) {
      throw this.translate(error, input.name);
    }
  }

  async update(id: string, input: UpdateGroupInput, context: Context): Promise<GroupDto> {
    const before = await this.require(id);
    try {
      const group = await this.groups.update(id, input);
      await this.record(context, 'group.updated', id, {
        name: group.name,
        changes: Object.fromEntries(
          Object.entries(input).map(([key, value]) => [
            key,
            { from: before[key as keyof UpdateGroupInput], to: value },
          ]),
        ),
      });
      return toGroupDto(group);
    } catch (error) {
      throw this.translate(error, input.name ?? before.name);
    }
  }

  async delete(id: string, context: Context): Promise<void> {
    const group = await this.require(id);
    await this.groups.delete(id);
    await this.record(context, 'group.deleted', id, {
      name: group.name,
      members: group.members.map((member) => member.user.username),
      grants: group.grants.map((grant) => grantLabel(grant.cluster.name, grant.namespace)),
    });
  }

  async addMember(groupId: string, userId: string, context: Context): Promise<void> {
    const group = await this.require(groupId);
    const user = UUID.test(userId) ? await this.users.findById(userId) : null;
    if (!user) throw new NotFoundException('User not found');
    if (await this.groups.addMember(groupId, userId, context.principal.userId)) {
      await this.record(context, 'group.member_added', groupId, {
        group: group.name,
        username: user.username,
        userId,
      });
    }
  }

  async removeMember(groupId: string, userId: string, context: Context): Promise<void> {
    const group = await this.require(groupId);
    const member = group.members.find((item) => item.userId === userId);
    if (!member) throw new NotFoundException('User is not a member of this group');
    await this.groups.removeMember(groupId, userId);
    await this.record(context, 'group.member_removed', groupId, {
      group: group.name,
      username: member.user.username,
      userId,
    });
  }

  async addGrant(groupId: string, input: CreateGrantInput, context: Context): Promise<GrantDto> {
    const group = await this.require(groupId);
    if (!(await this.groups.clusterExists(input.clusterId))) {
      throw new ValidationFailedException([{ path: 'clusterId', message: 'Cluster not found' }]);
    }
    try {
      const grant = await this.groups.createGrant({
        id: randomUUID(),
        groupId,
        clusterId: input.clusterId,
        namespace: input.namespace,
        createdById: context.principal.userId,
      });
      await this.record(context, 'grant.created', groupId, {
        group: group.name,
        grantId: grant.id,
        cluster: grant.cluster.name,
        clusterId: grant.clusterId,
        namespace: grant.namespace,
      });
      return toGrantDto(grant);
    } catch (error) {
      if (error instanceof GrantExistsError) {
        throw new ConflictException('This group already has this grant');
      }
      throw error;
    }
  }

  async removeGrant(groupId: string, grantId: string, context: Context): Promise<void> {
    const group = await this.require(groupId);
    const grant = UUID.test(grantId) ? await this.groups.findGrant(groupId, grantId) : null;
    if (!grant) throw new NotFoundException('Grant not found');
    await this.groups.deleteGrant(grantId);
    await this.record(context, 'grant.deleted', groupId, {
      group: group.name,
      grantId,
      cluster: grant.cluster.name,
      clusterId: grant.clusterId,
      namespace: grant.namespace,
    });
  }

  /** What a user can see: their groups and the effective (de-duplicated) grants. */
  async accessOf(userId: string): Promise<UserAccessDto> {
    const user = UUID.test(userId) ? await this.users.findById(userId) : null;
    if (!user) throw new NotFoundException('User not found');
    const [groups, grants] = await Promise.all([
      this.groups.groupsOfUser(userId),
      this.groups.grantsForUser(userId),
    ]);
    const scope = scopeFromGrants(grants);
    const effective =
      scope.kind === 'all'
        ? []
        : [
            ...scope.wholeClusterIds.map((clusterId) => ({ clusterId, namespace: null })),
            ...scope.namespaces,
          ];
    const clusters = new Map(
      (await this.groups.clusterNames(effective.map((grant) => grant.clusterId))).map((cluster) => [
        cluster.id,
        cluster,
      ]),
    );
    return {
      isPlatformAdmin: user.isPlatformAdmin,
      groups,
      grants: effective.flatMap((grant) => {
        const cluster = clusters.get(grant.clusterId);
        return cluster
          ? [
              {
                clusterId: grant.clusterId,
                clusterName: cluster.name,
                clusterDisplayName: cluster.displayName,
                namespace: grant.namespace,
              },
            ]
          : [];
      }),
    };
  }

  private async require(id: string): Promise<GroupDetail> {
    const group = UUID.test(id) ? await this.groups.findDetail(id) : null;
    if (!group) throw new NotFoundException('Group not found');
    return group;
  }

  private translate(error: unknown, name: string): unknown {
    return error instanceof GroupNameTakenError
      ? new ConflictException(`A group named "${name}" already exists`)
      : error;
  }

  private record(
    context: Context,
    action:
      | 'group.created'
      | 'group.updated'
      | 'group.deleted'
      | 'group.member_added'
      | 'group.member_removed'
      | 'grant.created'
      | 'grant.deleted',
    groupId: string,
    details: Record<string, unknown>,
  ): Promise<void> {
    return this.audit.record({
      ...context,
      action,
      targetType: 'group',
      targetId: groupId,
      details,
    });
  }
}
