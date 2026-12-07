import { Inject, Injectable } from '@nestjs/common';
import { DEFAULT_SEVERITIES, normalizeSeverities, type Severity } from '@vulnfleet/shared';
import type { EmailSettings } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export type EmailSettingsRecord = EmailSettings;
export type EmailSettingsWrite = Omit<EmailSettings, 'id' | 'updatedAt'>;

/** The outgoing email settings row, and the per-user count of emailed reports. */
@Injectable()
export class EmailRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  find(): Promise<EmailSettingsRecord | null> {
    return this.prisma.emailSettings.findUnique({ where: { id: 1 } });
  }

  save(data: EmailSettingsWrite): Promise<EmailSettingsRecord> {
    return this.prisma.emailSettings.upsert({
      where: { id: 1 },
      create: { id: 1, ...data },
      update: data,
    });
  }

  async updatePassword(
    secret: Pick<
      EmailSettings,
      'passwordCiphertext' | 'passwordIv' | 'passwordAuthTag' | 'passwordKeyVersion'
    >,
  ): Promise<void> {
    await this.prisma.emailSettings.updateMany({ where: { id: 1 }, data: secret });
  }

  async delete(): Promise<EmailSettingsRecord | null> {
    const existing = await this.find();
    if (!existing) return null;
    await this.prisma.emailSettings.deleteMany({ where: { id: 1 } });
    return existing;
  }

  /** Counted severities (System > Settings > Severity levels), most severe first. */
  async countedSeverities(): Promise<Severity[]> {
    const row = await this.prisma.settings.findUnique({
      where: { id: 1 },
      select: { severities: true },
    });
    return normalizeSeverities(row?.severities ?? DEFAULT_SEVERITIES);
  }

  /** Reports emailed by one actor since a time, from the audit log (shared by replicas). */
  countReportsSince(actor: { userId: string | null; label: string }, since: Date): Promise<number> {
    return this.prisma.auditEvent.count({
      where: {
        action: 'report.emailed',
        occurredAt: { gte: since },
        ...(actor.userId ? { actorUserId: actor.userId } : { actorLabel: actor.label }),
      },
    });
  }
}
