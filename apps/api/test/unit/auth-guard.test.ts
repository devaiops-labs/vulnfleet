import { ForbiddenException, UnauthorizedException, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { describe, expect, it } from 'vitest';
import {
  ALLOW_PENDING_PASSWORD_CHANGE,
  IS_PUBLIC,
  REQUIRES_PLATFORM_ADMIN,
  SKIP_CSRF,
} from '../../src/auth/auth.decorators.js';
import { AuthGuard } from '../../src/auth/auth.guard.js';
import type { Principal } from '../../src/auth/principal.js';
import type { SessionService } from '../../src/auth/session.service.js';
import type { Env } from '../../src/config/env.js';
import { testEnv } from '../helpers/test-env.js';

function context(
  metadata: Record<string, boolean>,
  request: { method: string; headers?: Record<string, string> },
): ExecutionContext {
  const handler = () => undefined;
  for (const [key, value] of Object.entries(metadata)) Reflect.defineMetadata(key, value, handler);
  const req = {
    ...request,
    headers: request.headers ?? {},
    header: (name: string) => request.headers?.[name.toLowerCase()],
  };
  return {
    getHandler: () => handler,
    getClass: () => Object,
    switchToHttp: () => ({ getRequest: () => req }),
  } as unknown as ExecutionContext;
}

const viewer: Principal = {
  userId: 'u1',
  label: 'viewer',
  isPlatformAdmin: false,
  provider: 'local',
};

function guard(env: Env, principal: Principal | null = null): AuthGuard {
  const sessions = { authenticate: () => Promise.resolve(principal) } as unknown as SessionService;
  return new AuthGuard(new Reflector(), env, sessions);
}

const CSRF = { 'x-vulnfleet-csrf': '1' };
const session = testEnv({ AUTH_MODE: 'session', PUBLIC_URL: 'https://vulnfleet.example.com' });

describe('AuthGuard', () => {
  it('lets public GET routes through without a session', async () => {
    await expect(
      guard(session).canActivate(context({ [IS_PUBLIC]: true }, { method: 'GET' })),
    ).resolves.toBe(true);
  });

  it('denies by default without a valid session', async () => {
    await expect(guard(session).canActivate(context({}, { method: 'GET' }))).rejects.toThrow(
      UnauthorizedException,
    );
  });

  it('dev mode authenticates as a platform admin', async () => {
    await expect(
      guard(testEnv({ AUTH_MODE: 'dev' })).canActivate(
        context({ [REQUIRES_PLATFORM_ADMIN]: true }, { method: 'GET' }),
      ),
    ).resolves.toBe(true);
  });

  it('requires the CSRF header on every state-changing request, public ones included', async () => {
    const g = guard(session, viewer);
    await expect(g.canActivate(context({}, { method: 'POST' }))).rejects.toThrow(
      ForbiddenException,
    );
    await expect(g.canActivate(context({ [IS_PUBLIC]: true }, { method: 'POST' }))).rejects.toThrow(
      ForbiddenException,
    );
    await expect(g.canActivate(context({}, { method: 'POST', headers: CSRF }))).resolves.toBe(true);
    await expect(
      g.canActivate(context({ [IS_PUBLIC]: true, [SKIP_CSRF]: true }, { method: 'POST' })),
    ).resolves.toBe(true);
  });

  it('refuses a foreign Origin and cross-site fetches', async () => {
    const g = guard(session, viewer);
    await expect(
      g.canActivate(
        context({}, { method: 'POST', headers: { ...CSRF, origin: 'https://evil.example' } }),
      ),
    ).rejects.toThrow('Origin not allowed');
    await expect(
      g.canActivate(
        context({}, { method: 'POST', headers: { ...CSRF, 'sec-fetch-site': 'cross-site' } }),
      ),
    ).rejects.toThrow('Cross-site request refused');
    await expect(
      g.canActivate(
        context(
          {},
          { method: 'POST', headers: { ...CSRF, origin: 'https://vulnfleet.example.com' } },
        ),
      ),
    ).resolves.toBe(true);
  });

  it('forbids admin routes to non-admins', async () => {
    const g = guard(session, viewer);
    await expect(
      g.canActivate(context({ [REQUIRES_PLATFORM_ADMIN]: true }, { method: 'GET' })),
    ).rejects.toThrow(ForbiddenException);
    await expect(g.canActivate(context({}, { method: 'GET' }))).resolves.toBe(true);
  });

  it('allows only the password change while it is pending', async () => {
    const g = guard(session, { ...viewer, mustChangePassword: true });
    await expect(g.canActivate(context({}, { method: 'GET' }))).rejects.toThrow(
      'Password change required',
    );
    await expect(
      g.canActivate(context({ [ALLOW_PENDING_PASSWORD_CHANGE]: true }, { method: 'GET' })),
    ).resolves.toBe(true);
  });
});
