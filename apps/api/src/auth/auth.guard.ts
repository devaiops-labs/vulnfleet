import {
  ForbiddenException,
  Inject,
  Injectable,
  Logger,
  UnauthorizedException,
  type CanActivate,
  type ExecutionContext,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { ApiTokenAuthenticator, readApiToken } from '../api-tokens/api-token-authenticator.js';
import type { Grant } from '../access/access-scope.js';
import {
  ALLOW_PENDING_PASSWORD_CHANGE,
  ALLOWS_API_TOKEN,
  IS_PUBLIC,
  REQUIRES_PLATFORM_ADMIN,
  SKIP_CSRF,
} from './auth.decorators.js';
import type { Principal, RequestWithPrincipal } from './principal.js';
import { SessionService } from './session.service.js';

export const CSRF_HEADER = 'x-vulnfleet-csrf';
export const PASSWORD_CHANGE_REQUIRED = 'Password change required';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const DEV_USER_HEADER = 'x-vulnfleet-dev-user';
const DEV_USER_PATTERN = /^[a-zA-Z0-9._@-]{1,64}$/;
const DEV_GRANTS_HEADER = 'x-vulnfleet-dev-grants';
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const DEV_GRANT_PATTERN = new RegExp(`^(${UUID})(?:/([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?))?$`);

/**
 * "X-Vulnfleet-Dev-Grants: <clusterId>,<clusterId>/<namespace>" (or "none"). Invalid entries
 * make the whole header invalid, which falls back to no grants: never to more access.
 */
export function parseDevGrants(value: string): Grant[] {
  if (value.trim() === 'none') return [];
  const grants: Grant[] = [];
  for (const entry of value.split(',')) {
    const match = DEV_GRANT_PATTERN.exec(entry.trim().toLowerCase());
    if (!match?.[1]) return [];
    grants.push({ clusterId: match[1], namespace: match[2] ?? null });
  }
  return grants;
}

/**
 * Global guard: deny by default. Every route needs a principal unless marked @Public().
 *
 * AUTH_MODE=session: the principal comes from the server-side session cookie (local
 * accounts or single sign-on). AUTH_MODE=dev treats every request as a platform admin
 * and is refused at startup in production.
 *
 * A request with an API token (Authorization: Bearer vfl_...) is judged by the token alone,
 * whatever cookie comes with it: reads only, on routes marked @AllowApiToken()
 * (docs/adr/0026).
 *
 * Every state-changing request, signed in or not (sign-in included), must carry the
 * X-Vulnfleet-CSRF header and, when the browser sends one, an Origin equal to PUBLIC_URL.
 * Browsers cannot send custom headers cross-site without a CORS preflight, which the API
 * never allows; SameSite=Lax cookies are a second layer (docs/adr/0008, 0010).
 */
@Injectable()
export class AuthGuard implements CanActivate {
  private readonly logger = new Logger(AuthGuard.name);

  constructor(
    @Inject(Reflector) private readonly reflector: Reflector,
    @Inject(ENV) private readonly env: Env,
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(ApiTokenAuthenticator) private readonly apiTokens: ApiTokenAuthenticator,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];
    const request = context.switchToHttp().getRequest<Request & RequestWithPrincipal>();
    const flag = (key: string) =>
      this.reflector.getAllAndOverride<boolean | undefined>(key, targets) === true;

    if (!SAFE_METHODS.has(request.method) && !flag(SKIP_CSRF)) this.checkCsrf(request);
    if (flag(IS_PUBLIC)) return true;

    const apiToken = readApiToken(request);
    if (apiToken !== null) {
      const principal = await this.apiTokens.authenticate(apiToken);
      if (!principal) throw new UnauthorizedException('Invalid or expired API token');
      if (!SAFE_METHODS.has(request.method) || !flag(ALLOWS_API_TOKEN)) {
        throw new ForbiddenException('API tokens can only read reports');
      }
      request.principal = principal;
      return true;
    }

    const principal = await this.authenticate(request);
    if (!principal) throw new UnauthorizedException('Authentication required');
    request.principal = principal;

    if (principal.mustChangePassword && !flag(ALLOW_PENDING_PASSWORD_CHANGE)) {
      throw new ForbiddenException(PASSWORD_CHANGE_REQUIRED);
    }
    if (flag(REQUIRES_PLATFORM_ADMIN) && !principal.isPlatformAdmin) {
      throw new ForbiddenException('Platform admin role required');
    }
    return true;
  }

  private checkCsrf(request: Request): void {
    if (request.header(CSRF_HEADER) !== '1') {
      throw new ForbiddenException('Missing CSRF header');
    }
    if (request.header('sec-fetch-site') === 'cross-site') {
      throw new ForbiddenException('Cross-site request refused');
    }
    const origin = request.header('origin');
    if (origin !== undefined && this.env.PUBLIC_URL && origin !== this.env.PUBLIC_URL) {
      throw new ForbiddenException('Origin not allowed');
    }
  }

  protected async authenticate(request: Request): Promise<Principal | null> {
    if (this.env.AUTH_MODE === 'dev') return devPrincipal(request);
    return this.sessions.authenticate(request);
  }

  logMode(): void {
    if (this.env.AUTH_MODE === 'dev') {
      this.logger.warn('AUTH_MODE=dev: every request is treated as a platform admin');
      return;
    }
    this.logger.log(
      this.env.LOCAL_LOGIN_ENABLED
        ? 'Sign-in: local accounts, and single sign-on when enabled in System > Settings'
        : 'Sign-in: single sign-on (local accounts only until it is enabled in System > Settings)',
    );
    if (!this.env.SESSION_COOKIE_SECURE) {
      this.logger.warn('SESSION_COOKIE_SECURE=false: session cookies are sent over plain HTTP');
    }
  }
}

function devPrincipal(request: Request): Principal {
  const requested = request.header(DEV_USER_HEADER);
  const grants = request.header(DEV_GRANTS_HEADER);
  if (grants !== undefined) {
    const label = requested && DEV_USER_PATTERN.test(requested) ? requested : 'dev-user';
    return {
      userId: null,
      label: `dev:${label}`,
      isPlatformAdmin: false,
      provider: 'dev',
      devGrants: parseDevGrants(grants),
    };
  }
  const label = requested && DEV_USER_PATTERN.test(requested) ? requested : 'dev-admin';
  return { userId: null, label: `dev:${label}`, isPlatformAdmin: true, provider: 'dev' };
}
