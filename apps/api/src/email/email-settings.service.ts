import {
  Inject,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import type { Request } from 'express';
import type {
  AdminEmailSettingsDto,
  EmailSettingsDto,
  EmailStatusDto,
  EmailTestResultDto,
  TestEmailSettingsInput,
  UpdateEmailSettingsInput,
} from '@vulnfleet/shared';
import { AuditService } from '../audit/audit.service.js';
import type { Actor } from '../auth/principal.js';
import { BrandingService } from '../branding/branding.service.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { TokenCipherService, type EncryptedSecret } from '../crypto/token-cipher.js';
import { EmailRepository, type EmailSettingsRecord } from './email.repository.js';
import {
  describeMailError,
  MAIL_SENDER,
  smtpHostProblem,
  type MailSender,
  type OutgoingMessage,
  type SmtpConnection,
} from './mailer.js';

/** Binds the encrypted SMTP password to the settings row. */
export const SMTP_PASSWORD_AAD = 'vulnfleet:smtp-password:1';

interface Context {
  principal: Actor;
  request?: Request;
}

/** Enabled outgoing email, with the password decrypted. Never leaves the api process. */
export interface ActiveEmail {
  connection: SmtpConnection;
  from: OutgoingMessage['from'];
  allowedDomains: string[];
}

function toSettingsDto(record: EmailSettingsRecord): EmailSettingsDto {
  return {
    enabled: record.enabled,
    host: record.host,
    port: record.port,
    security: record.security,
    username: record.username,
    passwordSet: record.passwordCiphertext !== null,
    fromAddress: record.fromAddress,
    fromName: record.fromName,
    allowedDomains: record.allowedDomains,
    updatedAt: record.updatedAt.toISOString(),
  };
}

function storedSecret(record: EmailSettingsRecord): EncryptedSecret | null {
  if (
    !record.passwordCiphertext ||
    !record.passwordIv ||
    !record.passwordAuthTag ||
    !record.passwordKeyVersion
  ) {
    return null;
  }
  return {
    ciphertext: Uint8Array.from(record.passwordCiphertext),
    iv: Uint8Array.from(record.passwordIv),
    authTag: Uint8Array.from(record.passwordAuthTag),
    keyVersion: record.passwordKeyVersion,
  };
}

/**
 * Outgoing email settings (docs/adr/0019), stored in the database and edited by platform
 * admins. The SMTP password is encrypted like cluster tokens and is write-only: never
 * returned, logged, or audited.
 */
@Injectable()
export class EmailSettingsService {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(EmailRepository) private readonly repository: EmailRepository,
    @Inject(TokenCipherService) private readonly cipher: TokenCipherService,
    @Inject(AuditService) private readonly audit: AuditService,
    @Inject(BrandingService) private readonly branding: BrandingService,
    @Inject(MAIL_SENDER) private readonly send: MailSender,
  ) {}

  async adminView(): Promise<AdminEmailSettingsDto> {
    const record = await this.repository.find();
    return {
      settings: record ? toSettingsDto(record) : null,
      limits: {
        maxRows: this.env.EMAIL_REPORT_MAX_ROWS,
        maxAttachmentBytes: this.env.EMAIL_REPORT_MAX_BYTES,
        perUserPerHour: this.env.EMAIL_REPORTS_PER_HOUR,
      },
    };
  }

  /** What every signed-in user needs to offer emailing a report. No secret is decrypted. */
  async status(): Promise<EmailStatusDto> {
    const record = await this.repository.find();
    return record?.enabled
      ? { enabled: true, allowedDomains: record.allowedDomains }
      : { enabled: false, allowedDomains: [] };
  }

  /** The enabled settings with the password decrypted, or null when email is off. */
  async active(): Promise<ActiveEmail | null> {
    const record = await this.repository.find();
    if (!record?.enabled) return null;
    return {
      connection: {
        host: record.host,
        port: record.port,
        security: record.security,
        username: record.username,
        password: await this.decryptPassword(record),
      },
      from: { address: record.fromAddress, name: record.fromName },
      allowedDomains: record.allowedDomains,
    };
  }

  async update(input: UpdateEmailSettingsInput, context: Context): Promise<AdminEmailSettingsDto> {
    this.checkHost(input.host);
    const before = await this.repository.find();
    const password = await this.passwordFor(input, before);
    if (input.username !== null && password === null) {
      throw new UnprocessableEntityException('Enter the password of the SMTP account');
    }
    const secret =
      password === null
        ? null
        : typeof input.password === 'string' || !before
          ? this.cipher.encrypt(password, SMTP_PASSWORD_AAD)
          : storedSecret(before);
    const saved = await this.repository.save({
      enabled: input.enabled,
      host: input.host,
      port: input.port,
      security: input.security,
      username: input.username,
      passwordCiphertext: secret ? Uint8Array.from(secret.ciphertext) : null,
      passwordIv: secret ? Uint8Array.from(secret.iv) : null,
      passwordAuthTag: secret ? Uint8Array.from(secret.authTag) : null,
      passwordKeyVersion: secret?.keyVersion ?? null,
      fromAddress: input.fromAddress,
      fromName: input.fromName,
      allowedDomains: input.allowedDomains,
      updatedById: context.principal.userId,
    });
    await this.audit.record({
      ...context,
      action: 'email_settings.updated',
      targetType: 'email_settings',
      targetId: 'smtp',
      details: { changes: this.changes(before, saved) },
    });
    return this.adminView();
  }

  async remove(context: Context): Promise<void> {
    const removed = await this.repository.delete();
    if (!removed) throw new NotFoundException('Email is not configured');
    await this.audit.record({
      ...context,
      action: 'email_settings.deleted',
      targetType: 'email_settings',
      targetId: 'smtp',
      details: { host: removed.host, port: removed.port },
    });
  }

  /** Sends a test message with the values in the form; the result is audited. */
  async test(input: TestEmailSettingsInput, context: Context): Promise<EmailTestResultDto> {
    const settings = input.settings;
    this.checkHost(settings.host);
    const before = await this.repository.find();
    const password = await this.passwordFor(settings, before);
    const brand = await this.branding.get();
    let result: EmailTestResultDto;
    try {
      await this.send(
        {
          host: settings.host,
          port: settings.port,
          security: settings.security,
          username: settings.username,
          password,
        },
        {
          from: { address: settings.fromAddress, name: settings.fromName },
          to: input.to,
          subject: `${brand.productName}: test message`,
          text:
            `This is a test message from ${brand.productName}.\n\n` +
            `If you can read it, the email settings work. Sent by ${context.principal.label}.\n`,
        },
      );
      result = { ok: true, message: `Test message sent to ${input.to}` };
    } catch (error) {
      result = { ok: false, message: describeMailError(error) };
    }
    await this.audit.record({
      ...context,
      action: 'email_settings.tested',
      targetType: 'email_settings',
      targetId: 'smtp',
      details: { to: input.to, host: settings.host, port: settings.port, ok: result.ok },
    });
    return result;
  }

  private checkHost(host: string): void {
    const problem = smtpHostProblem(host);
    if (problem) throw new UnprocessableEntityException(`SMTP server refused: ${problem}`);
  }

  /**
   * The password to use: the one typed, none (null), or the stored one. The stored password
   * is only reused for the same account on the same server, so an admin cannot send it to
   * another server by changing the host.
   */
  private async passwordFor(
    input: UpdateEmailSettingsInput,
    record: EmailSettingsRecord | null,
  ): Promise<string | null> {
    if (input.password !== undefined) return input.password;
    if (input.username === null) return null;
    if (!record || storedSecret(record) === null) return null;
    if (record.host !== input.host || record.username !== input.username) {
      throw new UnprocessableEntityException(
        'Enter the password again: the SMTP server or user name changed',
      );
    }
    return this.decryptPassword(record);
  }

  private async decryptPassword(record: EmailSettingsRecord): Promise<string | null> {
    const secret = storedSecret(record);
    if (!secret) return null;
    const plaintext = this.cipher.decrypt(secret, SMTP_PASSWORD_AAD);
    if (this.cipher.needsRotation(secret)) {
      const rotated = this.cipher.encrypt(plaintext, SMTP_PASSWORD_AAD);
      await this.repository.updatePassword({
        passwordCiphertext: Uint8Array.from(rotated.ciphertext),
        passwordIv: Uint8Array.from(rotated.iv),
        passwordAuthTag: Uint8Array.from(rotated.authTag),
        passwordKeyVersion: rotated.keyVersion,
      });
    }
    return plaintext;
  }

  private changes(
    before: EmailSettingsRecord | null,
    after: EmailSettingsRecord,
  ): Record<string, unknown> {
    const fields = [
      'enabled',
      'host',
      'port',
      'security',
      'username',
      'fromAddress',
      'fromName',
    ] as const;
    const changes: Record<string, unknown> = {};
    for (const field of fields) {
      if (before?.[field] !== after[field]) {
        changes[field] = { from: before?.[field] ?? null, to: after[field] };
      }
    }
    const domainsBefore = before?.allowedDomains ?? [];
    if (domainsBefore.join(',') !== after.allowedDomains.join(',')) {
      changes['allowedDomains'] = { from: domainsBefore, to: after.allowedDomains };
    }
    // "credential", not "password": the audit scrubber hides any key named like a secret,
    // and this only says that it changed.
    const hadSecret = before ? storedSecret(before) !== null : false;
    const hasSecret = storedSecret(after) !== null;
    const replaced =
      hasSecret &&
      (!before ||
        !hadSecret ||
        Buffer.compare(
          Buffer.from(before.passwordCiphertext ?? []),
          Buffer.from(after.passwordCiphertext ?? []),
        ) !== 0);
    if (replaced) changes['credential'] = 'replaced';
    else if (hadSecret && !hasSecret) changes['credential'] = 'removed';
    return changes;
  }
}
