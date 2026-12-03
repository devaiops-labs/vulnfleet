import {
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
  UnprocessableEntityException,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import type { ChangePasswordInput, LoginInput } from '@vulnfleet/shared';
import { AuditService } from '../audit/audit.service.js';
import { ValidationFailedException } from '../common/zod-validation.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { SsoSettingsService } from '../sso/sso-settings.service.js';
import { UsersRepository } from '../users/users.repository.js';
import { assertPasswordAllowed } from '../users/users.service.js';
import { hashPassword, needsRehash, verifyDummy, verifyPassword } from './password-hasher.js';
import { ANONYMOUS_ACTOR, type Principal } from './principal.js';
import { SessionService } from './session.service.js';

/** The only answer to a failed sign-in, whatever the reason. */
export const INVALID_CREDENTIALS = 'Invalid username or password';

/**
 * Username and password sign-in for local accounts. Failures are indistinguishable
 * (same message, same work for unknown users) and lock the account after
 * LOGIN_MAX_FAILURES attempts in a row for LOGIN_LOCK_MINUTES.
 */
@Injectable()
export class LocalAuthService {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(UsersRepository) private readonly users: UsersRepository,
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(AuditService) private readonly audit: AuditService,
    @Inject(SsoSettingsService) private readonly sso: SsoSettingsService,
  ) {}

  async login(input: LoginInput, request: Request, response: Response): Promise<void> {
    if (!(await this.sso.localLoginAllowed())) {
      throw new ForbiddenException('Local sign-in is disabled');
    }
    const user = await this.users.findLocalByUsername(input.username);
    if (!user?.passwordHash) {
      await verifyDummy(input.password);
      await this.audit.record({
        principal: ANONYMOUS_ACTOR,
        action: 'user.login_failed',
        details: { provider: 'local', reason: 'unknown_user' },
        request,
      });
      throw new UnauthorizedException(INVALID_CREDENTIALS);
    }

    const valid = await verifyPassword(input.password, user.passwordHash);
    const locked = user.lockedUntil !== null && user.lockedUntil > new Date();
    const failure = user.disabled ? 'disabled' : locked ? 'locked' : valid ? null : 'bad_password';
    if (failure) {
      let lockedNow = false;
      if (failure === 'bad_password') {
        const lockUntil = new Date(Date.now() + this.env.LOGIN_LOCK_MINUTES * 60_000);
        ({ locked: lockedNow } = await this.users.recordFailedLogin(
          user.id,
          this.env.LOGIN_MAX_FAILURES,
          lockUntil,
        ));
      }
      await this.audit.record({
        principal: { userId: user.id, label: user.username },
        action: 'user.login_failed',
        targetType: 'user',
        targetId: user.id,
        details: { provider: 'local', reason: failure, ...(lockedNow ? { lockedNow } : {}) },
        request,
      });
      throw new UnauthorizedException(INVALID_CREDENTIALS);
    }

    const rehash = needsRehash(user.passwordHash) ? await hashPassword(input.password) : undefined;
    await this.users.recordSuccessfulLogin(user.id, rehash);
    const session = this.sessions.newSession();
    await this.sessions.create(session, { userId: user.id, provider: 'LOCAL', request });
    this.sessions.setCookie(response, session.token);
    await this.audit.record({
      principal: { userId: user.id, label: user.username },
      action: 'user.login',
      targetType: 'user',
      targetId: user.id,
      details: { provider: 'local' },
      request,
    });
  }

  /** Changes the caller's own password. Other sessions of the user are ended. */
  async changePassword(
    principal: Principal,
    input: ChangePasswordInput,
    request: Request,
  ): Promise<void> {
    if (principal.provider !== 'local' || !principal.userId) {
      throw new UnprocessableEntityException('Only local accounts have a password in Vulnfleet');
    }
    const user = await this.users.findById(principal.userId);
    if (!user?.passwordHash) throw new UnauthorizedException('Authentication required');
    if (!(await verifyPassword(input.currentPassword, user.passwordHash))) {
      throw new ValidationFailedException([
        { path: 'currentPassword', message: 'Current password is incorrect' },
      ]);
    }
    assertPasswordAllowed(input.newPassword, user.username, 'newPassword');
    if (input.newPassword === input.currentPassword) {
      throw new ValidationFailedException([
        { path: 'newPassword', message: 'Must differ from the current password' },
      ]);
    }
    await this.users.update(user.id, {
      passwordHash: await hashPassword(input.newPassword),
      mustChangePassword: false,
      passwordChangedAt: new Date(),
    });
    await this.sessions.revokeAllForUser(user.id, principal.sessionId);
    await this.audit.record({
      principal,
      action: 'user.password_changed',
      targetType: 'user',
      targetId: user.id,
      request,
    });
  }
}
