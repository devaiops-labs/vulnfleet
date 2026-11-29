import { Inject, Injectable } from '@nestjs/common';
import type { AuthProvider, Session, User } from '../generated/prisma/client.js';
import type { EncryptedSecret } from '../crypto/token-cipher.js';
import { PrismaService } from '../prisma/prisma.service.js';

export type SessionWithUser = Session & { user: User };

@Injectable()
export class SessionsRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  async create(data: {
    id: string;
    userId: string;
    provider: AuthProvider;
    expiresAt: Date;
    oidcSid?: string | null;
    idToken?: EncryptedSecret | null;
    ipAddress: string | null;
    userAgent: string | null;
  }): Promise<void> {
    await this.prisma.session.create({
      data: {
        id: data.id,
        userId: data.userId,
        provider: data.provider,
        expiresAt: data.expiresAt,
        oidcSid: data.oidcSid ?? null,
        idTokenCiphertext: data.idToken?.ciphertext ?? null,
        idTokenIv: data.idToken?.iv ?? null,
        idTokenAuthTag: data.idToken?.authTag ?? null,
        idTokenKeyVersion: data.idToken?.keyVersion ?? null,
        ipAddress: data.ipAddress,
        userAgent: data.userAgent,
      },
    });
  }

  find(id: string): Promise<SessionWithUser | null> {
    return this.prisma.session.findUnique({ where: { id }, include: { user: true } });
  }

  async touch(id: string, at: Date): Promise<void> {
    await this.prisma.session.updateMany({ where: { id }, data: { lastSeenAt: at } });
  }

  /** Returns the deleted session, if it existed (for the id_token used in RP logout). */
  async delete(id: string): Promise<Session | null> {
    const rows = await this.prisma.$queryRaw<Session[]>`
      DELETE FROM sessions WHERE id = ${id} RETURNING *`;
    return rows[0] ?? null;
  }

  async deleteForUser(userId: string, exceptId?: string): Promise<number> {
    const result = await this.prisma.session.deleteMany({
      where: { userId, ...(exceptId ? { id: { not: exceptId } } : {}) },
    });
    return result.count;
  }

  /** Back-channel logout: by "sid" when given, otherwise every session of the subject. */
  async deleteOidc(input: { issuer: string; subject?: string; sid?: string }): Promise<number> {
    const result = await this.prisma.session.deleteMany({
      where: {
        provider: 'OIDC',
        ...(input.sid ? { oidcSid: input.sid } : {}),
        user: { issuer: input.issuer, ...(input.subject ? { subject: input.subject } : {}) },
      },
    });
    return result.count;
  }
}
