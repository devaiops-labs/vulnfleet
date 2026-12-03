import { Inject, Injectable } from '@nestjs/common';
import type { AuthProvider, SsoSettings } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export type SsoSettingsRecord = SsoSettings;

export type SsoSettingsWrite = Omit<SsoSettings, 'id' | 'createdAt' | 'updatedAt'>;

/** The single sign-on settings row (one provider for now) and the sessions it affects. */
@Injectable()
export class SsoRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  find(): Promise<SsoSettingsRecord | null> {
    return this.prisma.ssoSettings.findUnique({ where: { id: 1 } });
  }

  save(data: SsoSettingsWrite): Promise<SsoSettingsRecord> {
    return this.prisma.ssoSettings.upsert({
      where: { id: 1 },
      create: { id: 1, ...data },
      update: data,
    });
  }

  /** Creates the row only if there is none yet (several api replicas may start at once). */
  async createIfMissing(data: SsoSettingsWrite): Promise<boolean> {
    const result = await this.prisma.ssoSettings.createMany({
      data: [{ id: 1, ...data }],
      skipDuplicates: true,
    });
    return result.count > 0;
  }

  async updateSecret(
    secret: Pick<
      SsoSettings,
      'clientSecretCiphertext' | 'clientSecretIv' | 'clientSecretAuthTag' | 'clientSecretKeyVersion'
    >,
  ): Promise<void> {
    // Key rotation only: updatedAt is left alone, it tracks changes made by people.
    await this.prisma.$executeRaw`
      UPDATE sso_settings
      SET "clientSecretCiphertext" = ${Buffer.from(secret.clientSecretCiphertext)},
          "clientSecretIv" = ${Buffer.from(secret.clientSecretIv)},
          "clientSecretAuthTag" = ${Buffer.from(secret.clientSecretAuthTag)},
          "clientSecretKeyVersion" = ${secret.clientSecretKeyVersion}
      WHERE id = 1`;
  }

  async delete(): Promise<SsoSettingsRecord | null> {
    const rows = await this.prisma.ssoSettings.findMany({ where: { id: 1 } });
    await this.prisma.ssoSettings.deleteMany({ where: { id: 1 } });
    return rows[0] ?? null;
  }

  /** Ends every session opened with the given sign-in method. */
  async deleteSessions(provider: AuthProvider): Promise<number> {
    const result = await this.prisma.session.deleteMany({ where: { provider } });
    return result.count;
  }
}
