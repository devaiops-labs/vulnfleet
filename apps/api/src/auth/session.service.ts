import { Inject, Injectable } from '@nestjs/common';
import type { CookieOptions, Request, Response } from 'express';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import type { EncryptedSecret } from '../crypto/token-cipher.js';
import type { AuthProvider, Session } from '../generated/prisma/client.js';
import { SsoSettingsService } from '../sso/sso-settings.service.js';
import type { Principal } from './principal.js';
import { SessionsRepository } from './sessions.repository.js';
import { hashToken, newOpaqueToken, readCookie } from './tokens.js';

/** lastSeenAt is written at most this often, to keep reads cheap. */
const TOUCH_INTERVAL_MS = 60_000;

export function sessionCookieName(env: Env): string {
  // __Host-: Secure, Path=/, no Domain. The browser refuses it over plain HTTP.
  return env.SESSION_COOKIE_SECURE ? '__Host-vulnfleet_session' : 'vulnfleet_session';
}

export interface NewSession {
  /** Session id: sha256 of the cookie value. */
  id: string;
  /** The cookie value. Only ever sent to the browser. */
  token: string;
}

/**
 * Server-side sessions in PostgreSQL. The browser holds a random 256-bit token in an
 * HttpOnly cookie; the database keeps only its hash. Every request checks idle and
 * absolute expiry and that the user is still enabled.
 */
@Injectable()
export class SessionService {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(SessionsRepository) private readonly sessions: SessionsRepository,
    @Inject(SsoSettingsService) private readonly sso: SsoSettingsService,
  ) {}

  /** Session id and cookie value, before the row exists (OIDC binds the id_token to it). */
  newSession(): NewSession {
    const token = newOpaqueToken();
    return { id: hashToken(token), token };
  }

  async create(
    session: NewSession,
    input: {
      userId: string;
      provider: AuthProvider;
      request: Request;
      oidcSid?: string | null;
      idToken?: EncryptedSecret | null;
    },
  ): Promise<void> {
    await this.sessions.create({
      id: session.id,
      userId: input.userId,
      provider: input.provider,
      expiresAt: new Date(Date.now() + this.env.SESSION_ABSOLUTE_HOURS * 3_600_000),
      oidcSid: input.oidcSid ?? null,
      idToken: input.idToken ?? null,
      ipAddress: input.request.ip ?? null,
      userAgent: input.request.header('user-agent')?.slice(0, 512) ?? null,
    });
  }

  /** The principal of a valid session cookie, or null. Expired sessions are deleted. */
  async authenticate(request: Request): Promise<Principal | null> {
    const token = readCookie(request, sessionCookieName(this.env));
    if (!token) return null;
    const id = hashToken(token);
    const session = await this.sessions.find(id);
    if (!session) return null;
    const now = Date.now();
    const idleLimit = this.env.SESSION_IDLE_MINUTES * 60_000;
    if (
      session.expiresAt.getTime() <= now ||
      now - session.lastSeenAt.getTime() > idleLimit ||
      session.user.disabled ||
      // Single sign-on sessions are deleted when the provider is turned off or changed
      // (SsoSettingsService). Local ones end once local sign-in is no longer allowed.
      (session.provider === 'LOCAL' && !(await this.sso.localLoginAllowed()))
    ) {
      await this.sessions.delete(id);
      return null;
    }
    if (now - session.lastSeenAt.getTime() > TOUCH_INTERVAL_MS) {
      await this.sessions.touch(id, new Date(now));
    }
    const { user } = session;
    return {
      userId: user.id,
      label: user.username,
      displayName: user.displayName,
      email: user.email,
      isPlatformAdmin: user.isPlatformAdmin,
      provider: user.provider === 'LOCAL' ? 'local' : 'oidc',
      sessionId: id,
      mustChangePassword: user.provider === 'LOCAL' && user.mustChangePassword,
    };
  }

  revoke(sessionId: string): Promise<Session | null> {
    return this.sessions.delete(sessionId);
  }

  revokeAllForUser(userId: string, exceptSessionId?: string): Promise<number> {
    return this.sessions.deleteForUser(userId, exceptSessionId);
  }

  revokeOidc(input: { issuer: string; subject?: string; sid?: string }): Promise<number> {
    return this.sessions.deleteOidc(input);
  }

  setCookie(response: Response, token: string): void {
    response.cookie(sessionCookieName(this.env), token, {
      ...this.cookieOptions(),
      maxAge: this.env.SESSION_ABSOLUTE_HOURS * 3_600_000,
    });
  }

  clearCookie(response: Response): void {
    response.clearCookie(sessionCookieName(this.env), this.cookieOptions());
  }

  private cookieOptions(): CookieOptions {
    return { httpOnly: true, secure: this.env.SESSION_COOKIE_SECURE, sameSite: 'lax', path: '/' };
  }
}
