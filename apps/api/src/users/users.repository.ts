import { Inject, Injectable } from '@nestjs/common';
import { parseSort, type UserListQuery } from '@vulnfleet/shared';
import { Prisma, type User } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export type UserRecord = User;

export class UsernameTakenError extends Error {
  constructor() {
    super('Username already exists');
    this.name = 'UsernameTakenError';
  }
}

const SORT_COLUMNS = {
  username: 'username',
  displayName: 'displayName',
  lastLoginAt: 'lastLoginAt',
  createdAt: 'createdAt',
} as const;

function isUniqueViolation(error: unknown): boolean {
  return error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002';
}

/** Postgres raises 23505 for the expression index on lower(username). */
function isLocalUsernameViolation(error: unknown): boolean {
  if (isUniqueViolation(error)) return true;
  const text = error instanceof Error ? error.message : '';
  return text.includes('users_local_username_key');
}

@Injectable()
export class UsersRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  findById(id: string): Promise<UserRecord | null> {
    return this.prisma.user.findUnique({ where: { id } });
  }

  async findLocalByUsername(username: string): Promise<UserRecord | null> {
    return this.prisma.user.findFirst({
      where: { provider: 'LOCAL', username: { equals: username, mode: 'insensitive' } },
    });
  }

  findOidc(issuer: string, subject: string): Promise<UserRecord | null> {
    return this.prisma.user.findUnique({ where: { issuer_subject: { issuer, subject } } });
  }

  count(): Promise<number> {
    return this.prisma.user.count();
  }

  async createLocal(data: {
    id: string;
    username: string;
    displayName: string;
    email: string | null;
    passwordHash: string;
    isPlatformAdmin: boolean;
    mustChangePassword: boolean;
  }): Promise<UserRecord> {
    try {
      return await this.prisma.user.create({
        data: { ...data, provider: 'LOCAL', passwordChangedAt: new Date() },
      });
    } catch (error) {
      if (isLocalUsernameViolation(error)) throw new UsernameTakenError();
      throw error;
    }
  }

  /** Creates or refreshes a single sign-on user from the identity provider's claims. */
  upsertOidc(data: {
    id: string;
    issuer: string;
    subject: string;
    username: string;
    displayName: string;
    email: string | null;
  }): Promise<UserRecord> {
    const profile = { username: data.username, displayName: data.displayName, email: data.email };
    return this.prisma.user.upsert({
      where: { issuer_subject: { issuer: data.issuer, subject: data.subject } },
      create: {
        id: data.id,
        provider: 'OIDC',
        issuer: data.issuer,
        subject: data.subject,
        ...profile,
        // Never an admin by signing in: roles come only from System > Users (0.3.0).
        isPlatformAdmin: false,
      },
      // Only the profile follows the provider; roles and the disabled flag are the portal's.
      update: profile,
    });
  }

  async list(query: UserListQuery): Promise<{ items: UserRecord[]; total: number }> {
    const where: Prisma.UserWhereInput = {
      ...(query.provider ? { provider: query.provider === 'local' ? 'LOCAL' : 'OIDC' } : {}),
      ...(query.search
        ? {
            OR: [
              { username: { contains: query.search, mode: 'insensitive' } },
              { displayName: { contains: query.search, mode: 'insensitive' } },
              { email: { contains: query.search, mode: 'insensitive' } },
            ],
          }
        : {}),
    };
    const { field, direction } = parseSort(query.sort);
    const column = SORT_COLUMNS[field as keyof typeof SORT_COLUMNS];
    const [items, total] = await this.prisma.$transaction([
      this.prisma.user.findMany({
        where,
        orderBy: [
          column === 'lastLoginAt'
            ? { lastLoginAt: { sort: direction, nulls: 'last' } }
            : { [column]: direction },
          { id: 'asc' },
        ],
        skip: (query.page - 1) * query.pageSize,
        take: query.pageSize,
      }),
      this.prisma.user.count({ where }),
    ]);
    return { items, total };
  }

  update(id: string, data: Prisma.UserUpdateInput): Promise<UserRecord> {
    return this.prisma.user.update({ where: { id }, data });
  }

  /** Counts enabled platform admins other than the given user. */
  countOtherActiveAdmins(excludeId: string): Promise<number> {
    return this.prisma.user.count({
      where: { isPlatformAdmin: true, disabled: false, id: { not: excludeId } },
    });
  }

  /**
   * Records a failed sign-in and locks the account after `maxFailures` in a row. A failure
   * leaves the counter at 1 or more, except the one that locks the account (reset to 0).
   */
  async recordFailedLogin(
    id: string,
    maxFailures: number,
    lockUntil: Date,
  ): Promise<{ locked: boolean }> {
    const rows = await this.prisma.$queryRaw<{ locked: boolean }[]>`
      UPDATE users SET
        "failedLoginCount" = CASE WHEN "failedLoginCount" + 1 >= ${maxFailures} THEN 0
                                  ELSE "failedLoginCount" + 1 END,
        "lockedUntil" = CASE WHEN "failedLoginCount" + 1 >= ${maxFailures} THEN ${lockUntil}
                             ELSE "lockedUntil" END,
        "updatedAt" = now()
      WHERE id = ${id}::uuid
      RETURNING "failedLoginCount" = 0 AS locked`;
    return { locked: rows[0]?.locked ?? false };
  }

  recordSuccessfulLogin(id: string, passwordHash?: string): Promise<UserRecord> {
    return this.prisma.user.update({
      where: { id },
      data: {
        failedLoginCount: 0,
        lockedUntil: null,
        lastLoginAt: new Date(),
        ...(passwordHash ? { passwordHash } : {}),
      },
    });
  }
}
