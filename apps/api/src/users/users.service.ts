import { randomUUID } from 'node:crypto';
import {
  ConflictException,
  Inject,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import type { Request } from 'express';
import {
  passwordMatchesUsername,
  type CreateUserInput,
  type Paginated,
  type ResetPasswordInput,
  type UpdateUserInput,
  type UserDto,
  type UserListQuery,
} from '@vulnfleet/shared';
import { AuditService } from '../audit/audit.service.js';
import { hashPassword } from '../auth/password-hasher.js';
import type { Actor, Principal } from '../auth/principal.js';
import { SessionService } from '../auth/session.service.js';
import { ValidationFailedException } from '../common/zod-validation.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import type { Prisma } from '../generated/prisma/client.js';
import { UsernameTakenError, UsersRepository, type UserRecord } from './users.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function toUserDto(user: UserRecord, now = new Date()): UserDto {
  return {
    id: user.id,
    provider: user.provider === 'LOCAL' ? 'local' : 'oidc',
    username: user.username,
    displayName: user.displayName,
    email: user.email,
    isPlatformAdmin: user.isPlatformAdmin,
    disabled: user.disabled,
    mustChangePassword: user.mustChangePassword,
    locked: user.lockedUntil !== null && user.lockedUntil > now,
    issuer: user.issuer,
    lastLoginAt: user.lastLoginAt?.toISOString() ?? null,
    createdAt: user.createdAt.toISOString(),
    updatedAt: user.updatedAt.toISOString(),
  };
}

export function assertPasswordAllowed(password: string, username: string, path = 'password'): void {
  if (passwordMatchesUsername(password, username)) {
    throw new ValidationFailedException([
      { path, message: 'Must not be the same as the username' },
    ]);
  }
}

interface Context {
  principal: Actor;
  request?: Request;
}

/** User administration. Groups and per-cluster permissions arrive in Phase 4. */
@Injectable()
export class UsersService {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(UsersRepository) private readonly users: UsersRepository,
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  async list(query: UserListQuery): Promise<Paginated<UserDto>> {
    const { items, total } = await this.users.list(query);
    const now = new Date();
    return {
      items: items.map((user) => toUserDto(user, now)),
      page: query.page,
      pageSize: query.pageSize,
      total,
    };
  }

  async get(id: string): Promise<UserDto> {
    return toUserDto(await this.require(id));
  }

  async createLocal(input: CreateUserInput, context: Context): Promise<UserDto> {
    assertPasswordAllowed(input.password, input.username);
    let user: UserRecord;
    try {
      user = await this.users.createLocal({
        id: randomUUID(),
        username: input.username,
        displayName: input.displayName,
        email: input.email,
        passwordHash: await hashPassword(input.password),
        isPlatformAdmin: input.isPlatformAdmin,
        mustChangePassword: input.mustChangePassword,
      });
    } catch (error) {
      if (error instanceof UsernameTakenError) {
        throw new ConflictException(`A local user named "${input.username}" already exists`);
      }
      throw error;
    }
    await this.audit.record({
      ...context,
      action: 'user.created',
      targetType: 'user',
      targetId: user.id,
      details: {
        username: user.username,
        provider: 'local',
        isPlatformAdmin: user.isPlatformAdmin,
        changeRequiredAtSignIn: user.mustChangePassword,
      },
    });
    return toUserDto(user);
  }

  async update(
    id: string,
    input: UpdateUserInput,
    context: { principal: Principal; request: Request },
  ): Promise<UserDto> {
    const user = await this.require(id);
    const self = context.principal.userId === user.id;

    if (
      user.provider === 'OIDC' &&
      (input.displayName !== undefined || input.email !== undefined)
    ) {
      throw new UnprocessableEntityException(
        'Name and email of single sign-on users come from the identity provider',
      );
    }
    if (self && (input.disabled === true || input.isPlatformAdmin === false)) {
      throw new UnprocessableEntityException(
        'You cannot disable your own account or remove your own admin role',
      );
    }
    if (
      user.provider === 'OIDC' &&
      input.isPlatformAdmin === false &&
      user.subject !== null &&
      this.env.BOOTSTRAP_ADMIN_SUBS.includes(user.subject)
    ) {
      throw new UnprocessableEntityException(
        'This user is listed in BOOTSTRAP_ADMIN_SUBS; remove it there first',
      );
    }
    const losesAdmin =
      user.isPlatformAdmin && !user.disabled && (input.isPlatformAdmin === false || input.disabled);
    if (losesAdmin && (await this.users.countOtherActiveAdmins(user.id)) === 0) {
      throw new UnprocessableEntityException('At least one enabled platform admin must remain');
    }

    const data: Prisma.UserUpdateInput = {};
    if (input.displayName !== undefined) data.displayName = input.displayName;
    if (input.email !== undefined) data.email = input.email;
    if (input.isPlatformAdmin !== undefined) data.isPlatformAdmin = input.isPlatformAdmin;
    if (input.disabled !== undefined) data.disabled = input.disabled;
    const updated = await this.users.update(id, data);
    if (input.disabled === true) await this.sessions.revokeAllForUser(id);

    await this.audit.record({
      ...context,
      action: 'user.updated',
      targetType: 'user',
      targetId: id,
      details: {
        username: user.username,
        changes: Object.fromEntries(
          Object.entries(input).map(([key, value]) => [
            key,
            { from: user[key as keyof UpdateUserInput], to: value },
          ]),
        ),
      },
    });
    return toUserDto(updated);
  }

  async resetPassword(id: string, input: ResetPasswordInput, context: Context): Promise<UserDto> {
    const user = await this.require(id);
    if (user.provider !== 'LOCAL') {
      throw new UnprocessableEntityException('Single sign-on users have no password in Vulnfleet');
    }
    assertPasswordAllowed(input.password, user.username);
    const updated = await this.users.update(id, {
      passwordHash: await hashPassword(input.password),
      mustChangePassword: input.mustChangePassword,
      passwordChangedAt: new Date(),
      failedLoginCount: 0,
      lockedUntil: null,
    });
    // Any session opened with the old password ends now.
    await this.sessions.revokeAllForUser(id);
    await this.audit.record({
      ...context,
      action: 'user.password_reset',
      targetType: 'user',
      targetId: id,
      details: { username: user.username, changeRequiredAtSignIn: input.mustChangePassword },
    });
    return toUserDto(updated);
  }

  private async require(id: string): Promise<UserRecord> {
    const user = UUID.test(id) ? await this.users.findById(id) : null;
    if (!user) throw new NotFoundException('User not found');
    return user;
  }
}
