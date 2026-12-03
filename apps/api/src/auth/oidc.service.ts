import { createHash, randomUUID } from 'node:crypto';
import { Inject, Injectable, Logger, NotFoundException } from '@nestjs/common';
import type { Request, Response } from 'express';
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';
import * as client from 'openid-client';
import { AuditService } from '../audit/audit.service.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { TokenCipherService } from '../crypto/token-cipher.js';
import type { Session } from '../generated/prisma/client.js';
import { discoverProvider, describeError } from '../sso/sso-probe.js';
import {
  OIDC_CALLBACK_PATH,
  SsoSettingsService,
  type ActiveSso,
} from '../sso/sso-settings.service.js';
import { UsersRepository } from '../users/users.repository.js';
import { OidcFlowsRepository } from './oidc-flows.repository.js';
import { ANONYMOUS_ACTOR } from './principal.js';
import { SessionService } from './session.service.js';
import { hashToken, newOpaqueToken, readCookie } from './tokens.js';

export { OIDC_CALLBACK_PATH };
const FLOW_COOKIE = 'vulnfleet_oidc_flow';
const FLOW_COOKIE_PATH = '/api/v1/auth/oidc';
const FLOW_TTL_MS = 10 * 60_000;
const BACKCHANNEL_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

export function idTokenAad(sessionId: string): string {
  return `vulnfleet:id-token:${sessionId}`;
}

/**
 * Only same-site relative paths are accepted as a post-login destination, so the
 * login flow cannot be used as an open redirect.
 */
export function safeReturnTo(value: unknown): string {
  if (typeof value !== 'string' || value.length > 512) return '/';
  if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return '/';
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\\]/.test(value) || value.startsWith('/api/')) return '/';
  return value;
}

function claimString(value: unknown, max = 255): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim().slice(0, max) : null;
}

/**
 * OpenID Connect sign-in as a backend-for-frontend: the browser never sees a token.
 * Authorization code flow with PKCE (S256), state and nonce. The id_token is kept
 * encrypted, bound to its session, only to end the identity provider session at logout.
 */
@Injectable()
export class OidcService {
  private readonly logger = new Logger(OidcService.name);
  /** Discovery result of the current provider, keyed by issuer, client, and secret. */
  private discovered: { key: string; configuration: Promise<client.Configuration> } | undefined;
  private jwks: { uri: string; keys: ReturnType<typeof createRemoteJWKSet> } | undefined;

  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(OidcFlowsRepository) private readonly flows: OidcFlowsRepository,
    @Inject(UsersRepository) private readonly users: UsersRepository,
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(TokenCipherService) private readonly cipher: TokenCipherService,
    @Inject(AuditService) private readonly audit: AuditService,
    @Inject(SsoSettingsService) private readonly sso: SsoSettingsService,
  ) {}

  /** True when a platform admin enabled single sign-on (read from the database). */
  async enabled(): Promise<boolean> {
    return (await this.sso.signInOptions()) !== null;
  }

  /** Redirects the browser to the identity provider. */
  async startLogin(returnTo: unknown, response: Response): Promise<void> {
    const { sso, config } = await this.provider();
    const flowToken = newOpaqueToken();
    const codeVerifier = client.randomPKCECodeVerifier();
    const state = client.randomState();
    const nonce = client.randomNonce();
    await this.flows.create({
      id: hashToken(flowToken),
      state,
      nonce,
      codeVerifier,
      returnTo: safeReturnTo(returnTo),
      expiresAt: new Date(Date.now() + FLOW_TTL_MS),
    });
    response.cookie(FLOW_COOKIE, flowToken, {
      httpOnly: true,
      secure: this.env.SESSION_COOKIE_SECURE,
      sameSite: 'lax',
      path: FLOW_COOKIE_PATH,
      maxAge: FLOW_TTL_MS,
    });
    const url = client.buildAuthorizationUrl(config, {
      redirect_uri: this.redirectUri(),
      scope: sso.scopes,
      response_type: 'code',
      code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
      code_challenge_method: 'S256',
      state,
      nonce,
    });
    response.redirect(302, url.href);
  }

  /** Completes the sign-in and redirects to the page the user started from. */
  async handleCallback(request: Request, response: Response): Promise<void> {
    const flowToken = readCookie(request, FLOW_COOKIE);
    response.clearCookie(FLOW_COOKIE, { path: FLOW_COOKIE_PATH });
    const flow = flowToken ? await this.flows.take(hashToken(flowToken)) : null;
    if (!flow || flow.expiresAt <= new Date()) {
      await this.failure(request, 'missing_or_expired_flow');
      response.redirect(302, '/login?error=sso_failed');
      return;
    }

    let tokens: Awaited<ReturnType<typeof client.authorizationCodeGrant>>;
    try {
      const { config } = await this.provider();
      tokens = await client.authorizationCodeGrant(config, this.currentUrl(request), {
        pkceCodeVerifier: flow.codeVerifier,
        expectedState: flow.state,
        expectedNonce: flow.nonce,
        idTokenExpected: true,
      });
    } catch (error) {
      // Library messages describe the failed check, never token contents.
      this.logger.warn(
        { reason: error instanceof Error ? error.message : 'unknown' },
        'OIDC callback rejected',
      );
      await this.failure(request, 'callback_rejected');
      response.redirect(302, '/login?error=sso_failed');
      return;
    }

    const claims = tokens.claims();
    const issuer = claimString(claims?.iss, 2048);
    const subject = claimString(claims?.sub);
    if (!claims || !issuer || !subject || !tokens.id_token) {
      await this.failure(request, 'missing_claims');
      response.redirect(302, '/login?error=sso_failed');
      return;
    }
    const username =
      claimString(claims['preferred_username']) ?? claimString(claims['email']) ?? subject;
    const user = await this.users.upsertOidc({
      id: randomUUID(),
      issuer,
      subject,
      username,
      displayName: claimString(claims['name'], 100) ?? username,
      email: claimString(claims['email'], 254),
    });
    const actor = { userId: user.id, label: user.username };
    if (user.disabled) {
      await this.audit.record({
        principal: actor,
        action: 'user.login_failed',
        targetType: 'user',
        targetId: user.id,
        details: { provider: 'oidc', reason: 'disabled' },
        request,
      });
      response.redirect(302, '/login?error=sso_denied');
      return;
    }

    await this.users.recordSuccessfulLogin(user.id);
    const session = this.sessions.newSession();
    await this.sessions.create(session, {
      userId: user.id,
      provider: 'OIDC',
      request,
      oidcSid: claimString(claims['sid']),
      idToken: this.cipher.encrypt(tokens.id_token, idTokenAad(session.id)),
    });
    this.sessions.setCookie(response, session.token);
    await this.audit.record({
      principal: actor,
      action: 'user.login',
      targetType: 'user',
      targetId: user.id,
      details: { provider: 'oidc' },
      request,
    });
    response.redirect(302, flow.returnTo);
  }

  /** Identity provider logout page for an ended single sign-on session, if it has one. */
  async endSessionUrl(session: Session): Promise<string | null> {
    if (session.provider !== 'OIDC') return null;
    try {
      const { sso, config } = await this.provider();
      if (!config.serverMetadata().end_session_endpoint) return null;
      const parameters: Record<string, string> = {
        client_id: sso.clientId,
        post_logout_redirect_uri: `${this.publicUrl()}/login`,
      };
      if (
        session.idTokenCiphertext &&
        session.idTokenIv &&
        session.idTokenAuthTag &&
        session.idTokenKeyVersion
      ) {
        parameters['id_token_hint'] = this.cipher.decrypt(
          {
            ciphertext: Uint8Array.from(session.idTokenCiphertext),
            iv: Uint8Array.from(session.idTokenIv),
            authTag: Uint8Array.from(session.idTokenAuthTag),
            keyVersion: session.idTokenKeyVersion,
          },
          idTokenAad(session.id),
        );
      }
      return client.buildEndSessionUrl(config, parameters).href;
    } catch (error) {
      this.logger.warn(
        { reason: describeError(error) },
        'Could not build the identity provider logout URL',
      );
      return null;
    }
  }

  /**
   * OpenID Connect Back-Channel Logout 1.0: the identity provider tells us a session
   * ended. The logout token is a JWT signed with the provider's keys.
   */
  async backchannelLogout(logoutToken: unknown): Promise<boolean> {
    if (typeof logoutToken !== 'string' || logoutToken.length > 16_384) return false;
    let payload: JWTPayload;
    try {
      const { sso, config } = await this.provider();
      const metadata = config.serverMetadata();
      if (!metadata.jwks_uri) return false;
      if (this.jwks?.uri !== metadata.jwks_uri) {
        this.jwks = {
          uri: metadata.jwks_uri,
          keys: createRemoteJWKSet(new URL(metadata.jwks_uri)),
        };
      }
      ({ payload } = await jwtVerify(logoutToken, this.jwks.keys, {
        issuer: metadata.issuer,
        audience: sso.clientId,
        maxTokenAge: '5m',
        requiredClaims: ['iat', 'jti'],
      }));
    } catch (error) {
      this.logger.warn(
        { reason: error instanceof Error ? error.message : 'unknown' },
        'Back-channel logout token rejected',
      );
      return false;
    }
    const events = payload['events'];
    const hasEvent = typeof events === 'object' && events !== null && BACKCHANNEL_EVENT in events;
    const sid = claimString(payload['sid']);
    const subject = claimString(payload.sub);
    if (!hasEvent || 'nonce' in payload || (!sid && !subject) || !payload.iss) return false;
    const ended = await this.sessions.revokeOidc({
      issuer: payload.iss,
      ...(sid ? { sid } : {}),
      ...(subject ? { subject } : {}),
    });
    this.logger.log({ ended }, 'Back-channel logout processed');
    return true;
  }

  private failure(request: Request, reason: string): Promise<void> {
    return this.audit.record({
      principal: ANONYMOUS_ACTOR,
      action: 'user.login_failed',
      details: { provider: 'oidc', reason },
      request,
    });
  }

  /**
   * The enabled provider and its discovery document. Settings are read from the database
   * on every call, so a change made on any api replica applies here at once; discovery is
   * cached until the issuer, client, or secret changes.
   */
  private async provider(): Promise<{ sso: ActiveSso; config: client.Configuration }> {
    const sso = await this.sso.active();
    if (!sso) throw new NotFoundException('Single sign-on is not enabled');
    const key = createHash('sha256')
      .update(`${sso.issuerUrl}\n${sso.clientId}\n${sso.clientSecret}`)
      .digest('hex');
    let discovered = this.discovered;
    if (discovered?.key !== key) {
      const configuration = discoverProvider(sso);
      discovered = { key, configuration };
      this.discovered = discovered;
      // Do not cache a failure: the identity provider may simply be starting.
      configuration.catch(() => {
        if (this.discovered?.configuration === configuration) this.discovered = undefined;
      });
    }
    return { sso, config: await discovered.configuration };
  }

  private publicUrl(): string {
    const url = this.env.PUBLIC_URL;
    if (!url) throw new Error('PUBLIC_URL is not configured');
    return url;
  }

  private redirectUri(): string {
    return `${this.publicUrl()}${OIDC_CALLBACK_PATH}`;
  }

  /** The callback URL as the identity provider sent it, rebuilt from PUBLIC_URL. */
  private currentUrl(request: Request): URL {
    const query = request.originalUrl.includes('?')
      ? request.originalUrl.slice(request.originalUrl.indexOf('?'))
      : '';
    return new URL(`${this.redirectUri()}${query}`);
  }
}
