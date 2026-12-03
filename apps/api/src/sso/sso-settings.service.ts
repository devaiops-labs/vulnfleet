import {
  Inject,
  Injectable,
  Logger,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import type { Request } from 'express';
import {
  SSO_PROVIDER_TYPES,
  ssoProviderTypeSchema,
  type AdminSsoSettingsDto,
  type SsoProviderDto,
  type SsoProviderType,
  type SsoTestResultDto,
  type TestSsoConnectionInput,
  type UpdateSsoSettingsInput,
} from '@vulnfleet/shared';
import { AuditService } from '../audit/audit.service.js';
import { SYSTEM_ACTOR, type Actor } from '../auth/principal.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { TokenCipherService, type EncryptedSecret } from '../crypto/token-cipher.js';
import { probeProvider, type SsoConnection } from './sso-probe.js';
import { SsoRepository, type SsoSettingsRecord } from './sso.repository.js';

export const OIDC_CALLBACK_PATH = '/api/v1/auth/oidc/callback';
export const OIDC_BACKCHANNEL_PATH = '/api/v1/auth/oidc/backchannel-logout';

/** Binds the encrypted client secret to the settings row. */
export const SSO_SECRET_AAD = 'vulnfleet:sso-client-secret:1';

/** An enabled provider, with its secret decrypted. Never leaves the api process. */
export interface ActiveSso extends SsoConnection {
  scopes: string;
  buttonLabel: string;
  autoRedirect: boolean;
}

interface Context {
  principal: Actor;
  request?: Request;
}

function toProviderDto(record: SsoSettingsRecord): SsoProviderDto {
  return {
    type: ssoProviderTypeSchema.parse(record.providerType),
    enabled: record.enabled,
    issuerUrl: record.issuerUrl,
    clientId: record.clientId,
    clientSecretSet: true,
    scopes: record.scopes,
    buttonLabel: record.buttonLabel,
    autoRedirect: record.autoRedirect,
    importedFromEnv: record.importedFromEnv,
    updatedAt: record.updatedAt.toISOString(),
  };
}

function storedSecret(record: SsoSettingsRecord): EncryptedSecret {
  return {
    ciphertext: Uint8Array.from(record.clientSecretCiphertext),
    iv: Uint8Array.from(record.clientSecretIv),
    authTag: Uint8Array.from(record.clientSecretAuthTag),
    keyVersion: record.clientSecretKeyVersion,
  };
}

/**
 * Single sign-on settings (docs/adr/0017), stored in the database and edited by platform
 * admins. The client secret is encrypted like cluster tokens and is write-only. Every
 * read goes to the database, so a change made on one api replica applies on all of them.
 */
@Injectable()
export class SsoSettingsService {
  private readonly logger = new Logger(SsoSettingsService.name);

  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(SsoRepository) private readonly repository: SsoRepository,
    @Inject(TokenCipherService) private readonly cipher: TokenCipherService,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  /** The enabled provider with its decrypted secret, or null when SSO is off. */
  async active(): Promise<ActiveSso | null> {
    const record = await this.repository.find();
    if (!record?.enabled) return null;
    return {
      type: ssoProviderTypeSchema.parse(record.providerType),
      issuerUrl: record.issuerUrl,
      clientId: record.clientId,
      clientSecret: await this.decryptSecret(record),
      scopes: record.scopes,
      buttonLabel: record.buttonLabel,
      autoRedirect: record.autoRedirect,
    };
  }

  /** What the sign-in page needs. No secret is decrypted. */
  async signInOptions(): Promise<{ buttonLabel: string; autoRedirect: boolean } | null> {
    const record = await this.repository.find();
    return record?.enabled
      ? { buttonLabel: record.buttonLabel, autoRedirect: record.autoRedirect }
      : null;
  }

  /**
   * Local accounts always work unless LOCAL_LOGIN_ENABLED=false, and even then until
   * single sign-on is enabled: an installation is never left without a way to sign in.
   */
  async localLoginAllowed(): Promise<boolean> {
    if (this.env.LOCAL_LOGIN_ENABLED) return true;
    const record = await this.repository.find();
    return !record?.enabled;
  }

  async adminView(): Promise<AdminSsoSettingsDto> {
    const record = await this.repository.find();
    const base = this.env.PUBLIC_URL;
    return {
      supportedTypes: SSO_PROVIDER_TYPES.map((entry) => ({ ...entry })),
      provider: record ? toProviderDto(record) : null,
      urls: base
        ? {
            redirectUri: `${base}${OIDC_CALLBACK_PATH}`,
            postLogoutRedirectUri: `${base}/login`,
            backchannelLogoutUri: `${base}${OIDC_BACKCHANNEL_PATH}`,
            localSignInUrl: `${base}/login?local=1`,
          }
        : null,
      localLoginEnabled: this.env.LOCAL_LOGIN_ENABLED,
    };
  }

  /** The connection to test: the secret typed in the form, or the stored one. */
  async connectionFor(input: TestSsoConnectionInput): Promise<SsoConnection> {
    const clientSecret = input.clientSecret ?? (await this.storedSecretFor(input));
    return { type: input.type, issuerUrl: input.issuerUrl, clientId: input.clientId, clientSecret };
  }

  async test(input: TestSsoConnectionInput): Promise<SsoTestResultDto> {
    return probeProvider(await this.connectionFor(input), this.redirectUri());
  }

  private redirectUri(): string | undefined {
    return this.env.PUBLIC_URL ? `${this.env.PUBLIC_URL}${OIDC_CALLBACK_PATH}` : undefined;
  }

  /**
   * Saves the settings. Enabling (or staying enabled) requires a successful connection
   * test with the new values, so a typo cannot lock people out of single sign-on.
   */
  async update(
    input: UpdateSsoSettingsInput,
    context: Context,
    probe: (connection: SsoConnection) => Promise<SsoTestResultDto> = (connection) =>
      probeProvider(connection, this.redirectUri()),
  ): Promise<AdminSsoSettingsDto> {
    const before = await this.repository.find();
    if (!before && input.clientSecret === undefined) {
      throw new UnprocessableEntityException('Enter the client secret');
    }
    if (input.enabled && !this.env.PUBLIC_URL) {
      throw new UnprocessableEntityException(
        'Set PUBLIC_URL (the browser-facing address of Vulnfleet) before enabling single sign-on',
      );
    }
    const connection = await this.connectionFor(input);
    if (input.enabled) {
      const result = await probe(connection);
      if (!result.ok) {
        const failed = result.steps.find((step) => step.status === 'error');
        throw new UnprocessableEntityException(
          `Connection test failed: ${failed?.message ?? 'unknown error'}`,
        );
      }
    }

    const secret =
      input.clientSecret !== undefined || !before
        ? this.cipher.encrypt(connection.clientSecret, SSO_SECRET_AAD)
        : storedSecret(before);
    const saved = await this.repository.save({
      providerType: input.type,
      enabled: input.enabled,
      issuerUrl: input.issuerUrl,
      clientId: input.clientId,
      clientSecretCiphertext: Uint8Array.from(secret.ciphertext),
      clientSecretIv: Uint8Array.from(secret.iv),
      clientSecretAuthTag: Uint8Array.from(secret.authTag),
      clientSecretKeyVersion: secret.keyVersion,
      scopes: input.scopes,
      buttonLabel: input.buttonLabel,
      autoRedirect: input.autoRedirect,
      importedFromEnv: before?.importedFromEnv ?? false,
      updatedById: context.principal.userId,
    });

    // Sessions opened through a provider that is now off, or a different one, end now.
    const providerChanged =
      before !== null &&
      (before.issuerUrl !== saved.issuerUrl || before.clientId !== saved.clientId);
    const endedSessions =
      (before?.enabled && !saved.enabled) || providerChanged
        ? await this.repository.deleteSessions('OIDC')
        : 0;

    await this.audit.record({
      ...context,
      action: 'sso.updated',
      targetType: 'sso',
      targetId: saved.providerType,
      details: {
        changes: this.changes(before, saved, input.clientSecret !== undefined),
        ...(endedSessions > 0 ? { endedSessions } : {}),
      },
    });
    return this.adminView();
  }

  /** Removes the provider: single sign-on stops and its sessions end. Users are kept. */
  async remove(context: Context): Promise<void> {
    const removed = await this.repository.delete();
    if (!removed) throw new NotFoundException('Single sign-on is not configured');
    const endedSessions = await this.repository.deleteSessions('OIDC');
    await this.audit.record({
      ...context,
      action: 'sso.deleted',
      targetType: 'sso',
      targetId: removed.providerType,
      details: { issuerUrl: removed.issuerUrl, clientId: removed.clientId, endedSessions },
    });
  }

  /** Break glass (CLI): turns single sign-on and the automatic redirect off. */
  async disable(context: Context): Promise<boolean> {
    const record = await this.repository.find();
    if (!record?.enabled) return false;
    await this.repository.save({
      providerType: record.providerType,
      issuerUrl: record.issuerUrl,
      clientId: record.clientId,
      clientSecretCiphertext: record.clientSecretCiphertext,
      clientSecretIv: record.clientSecretIv,
      clientSecretAuthTag: record.clientSecretAuthTag,
      clientSecretKeyVersion: record.clientSecretKeyVersion,
      scopes: record.scopes,
      buttonLabel: record.buttonLabel,
      importedFromEnv: record.importedFromEnv,
      enabled: false,
      autoRedirect: false,
      updatedById: context.principal.userId,
    });
    const endedSessions = await this.repository.deleteSessions('OIDC');
    await this.audit.record({
      ...context,
      action: 'sso.updated',
      targetType: 'sso',
      targetId: record.providerType,
      details: {
        changes: {
          enabled: { from: true, to: false },
          ...(record.autoRedirect ? { autoRedirect: { from: true, to: false } } : {}),
        },
        endedSessions,
      },
    });
    return true;
  }

  /**
   * Upgrade from 0.2: the OIDC_* variables are copied once into the database, enabled as
   * before, and ignored from then on (they are deprecated). Runs at api startup.
   */
  async importFromEnvironment(): Promise<void> {
    if (this.env.BOOTSTRAP_ADMIN_SUBS) {
      this.logger.warn(
        'BOOTSTRAP_ADMIN_SUBS is no longer supported and is ignored: single sign-on users ' +
          'start without any role. Promote them in System > Users.',
      );
    }
    const { OIDC_ENABLED, OIDC_ISSUER_URL, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET } = this.env;
    if (!OIDC_ENABLED || !OIDC_ISSUER_URL || !OIDC_CLIENT_ID || !OIDC_CLIENT_SECRET) return;
    const secret = this.cipher.encrypt(OIDC_CLIENT_SECRET, SSO_SECRET_AAD);
    const created = await this.repository.createIfMissing({
      providerType: 'keycloak-oidc' satisfies SsoProviderType,
      enabled: true,
      issuerUrl: OIDC_ISSUER_URL.replace(/\/+$/, ''),
      clientId: OIDC_CLIENT_ID,
      clientSecretCiphertext: Uint8Array.from(secret.ciphertext),
      clientSecretIv: Uint8Array.from(secret.iv),
      clientSecretAuthTag: Uint8Array.from(secret.authTag),
      clientSecretKeyVersion: secret.keyVersion,
      scopes: this.env.OIDC_SCOPES,
      buttonLabel: `Sign in with ${this.env.OIDC_DISPLAY_NAME}`.slice(0, 64),
      autoRedirect: false,
      importedFromEnv: true,
      updatedById: null,
    });
    if (created) {
      await this.audit.record({
        principal: SYSTEM_ACTOR,
        action: 'sso.imported',
        targetType: 'sso',
        targetId: 'keycloak-oidc',
        details: { issuerUrl: OIDC_ISSUER_URL, clientId: OIDC_CLIENT_ID },
      });
      this.logger.warn(
        'Single sign-on was imported from the OIDC_* variables into System > Settings > ' +
          'Single sign on. Those variables are deprecated and now ignored: remove them.',
      );
    } else {
      this.logger.warn(
        'OIDC_* variables are ignored: single sign-on is configured in System > Settings > ' +
          'Single sign on. Remove them.',
      );
    }
  }

  private async storedSecretFor(input: TestSsoConnectionInput): Promise<string> {
    const record = await this.repository.find();
    if (!record) throw new UnprocessableEntityException('Enter the client secret');
    // The stored secret is only reused for the same client of the same provider, so an
    // admin cannot send it to another server by changing the issuer URL.
    if (record.issuerUrl !== input.issuerUrl || record.clientId !== input.clientId) {
      throw new UnprocessableEntityException(
        'Enter the client secret again: the issuer URL or client ID changed',
      );
    }
    return this.decryptSecret(record);
  }

  private async decryptSecret(record: SsoSettingsRecord): Promise<string> {
    const secret = storedSecret(record);
    const plaintext = this.cipher.decrypt(secret, SSO_SECRET_AAD);
    if (this.cipher.needsRotation(secret)) {
      const rotated = this.cipher.encrypt(plaintext, SSO_SECRET_AAD);
      await this.repository.updateSecret({
        clientSecretCiphertext: Uint8Array.from(rotated.ciphertext),
        clientSecretIv: Uint8Array.from(rotated.iv),
        clientSecretAuthTag: Uint8Array.from(rotated.authTag),
        clientSecretKeyVersion: rotated.keyVersion,
      });
    }
    return plaintext;
  }

  private changes(
    before: SsoSettingsRecord | null,
    after: SsoSettingsRecord,
    secretReplaced: boolean,
  ): Record<string, unknown> {
    const fields = [
      'providerType',
      'enabled',
      'issuerUrl',
      'clientId',
      'scopes',
      'buttonLabel',
      'autoRedirect',
    ] as const;
    const changes: Record<string, unknown> = {};
    for (const field of fields) {
      if (before?.[field] !== after[field]) {
        changes[field] = { from: before?.[field] ?? null, to: after[field] };
      }
    }
    // "clientCredential", not "clientSecret": the audit scrubber hides any key named
    // like a secret, and this only says that it changed.
    if (secretReplaced) changes['clientCredential'] = 'replaced';
    return changes;
  }
}
