import { createParamDecorator, SetMetadata } from '@nestjs/common';
import type { Request } from 'express';
import type { Principal, RequestWithPrincipal } from './principal.js';

export const IS_PUBLIC = 'vulnfleet:isPublic';
export const REQUIRES_PLATFORM_ADMIN = 'vulnfleet:requiresPlatformAdmin';

/** Route needs no authentication (health probes, sign-in). */
export const Public = () => SetMetadata(IS_PUBLIC, true);

/** Route is restricted to platform admins. */
export const PlatformAdminOnly = () => SetMetadata(REQUIRES_PLATFORM_ADMIN, true);

export const CurrentPrincipal = createParamDecorator((_data: unknown, context): Principal => {
  const request = context.switchToHttp().getRequest<Request & RequestWithPrincipal>();
  if (!request.principal) throw new Error('No principal on an authenticated route');
  return request.principal;
});

export const ALLOW_PENDING_PASSWORD_CHANGE = 'vulnfleet:allowPendingPasswordChange';
export const ALLOWS_API_TOKEN = 'vulnfleet:allowsApiToken';
export const SKIP_CSRF = 'vulnfleet:skipCsrf';

/** Route stays reachable while a local user must still change their password. */
export const AllowPendingPasswordChange = () => SetMetadata(ALLOW_PENDING_PASSWORD_CHANGE, true);

/**
 * Server-to-server endpoint (identity provider back-channel): no browser, no cookie,
 * so no CSRF header. Authenticated by its own signed payload instead.
 */
export const SkipCsrf = () => SetMetadata(SKIP_CSRF, true);

/**
 * The GET routes of this controller also accept a read-only API token (docs/adr/0026).
 * Without it a token gets a 403, so a new route is never open to tokens by accident.
 */
export const AllowApiToken = () => SetMetadata(ALLOWS_API_TOKEN, true);
