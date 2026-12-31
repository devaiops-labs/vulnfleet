import {
  Body,
  Controller,
  ForbiddenException,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  NotFoundException,
  Post,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import {
  ApiBody,
  ApiExcludeEndpoint,
  ApiHeader,
  ApiOperation,
  ApiResponse,
  ApiTags,
} from '@nestjs/swagger';
import type { Request, Response } from 'express';
import {
  authConfigSchema,
  changePasswordSchema,
  currentUserSchema,
  loginSchema,
  logoutResultSchema,
  type AuthConfigDto,
  type ChangePasswordInput,
  type CurrentUserDto,
  type LoginInput,
  type LogoutResultDto,
} from '@vulnfleet/shared';
import { AuditService } from '../audit/audit.service.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import {
  AllowPendingPasswordChange,
  CurrentPrincipal,
  Public,
  SkipCsrf,
} from './auth.decorators.js';
import { LocalAuthService } from './local-auth.service.js';
import { OidcService } from './oidc.service.js';
import type { Principal } from './principal.js';
import { SessionService } from './session.service.js';
import { SsoSettingsService } from '../sso/sso-settings.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

@ApiTags('auth')
@Controller('auth')
export class AuthController {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(LocalAuthService) private readonly local: LocalAuthService,
    @Inject(OidcService) private readonly oidc: OidcService,
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(AuditService) private readonly audit: AuditService,
    @Inject(SsoSettingsService) private readonly sso: SsoSettingsService,
  ) {}

  @Public()
  @Get('config')
  @ApiOperation({ summary: 'Sign-in methods offered by this portal' })
  @ApiResponse({ status: 200, schema: openApiSchema(authConfigSchema) })
  async config(): Promise<AuthConfigDto> {
    if (this.env.AUTH_MODE !== 'session') {
      return { mode: this.env.AUTH_MODE, localLogin: false, oidc: null };
    }
    const [localLogin, oidc] = await Promise.all([
      this.sso.localLoginAllowed(),
      this.sso.signInOptions(),
    ]);
    return { mode: 'session', localLogin, oidc };
  }

  @Public()
  @Post('login')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Sign in with a local account. Sets the session cookie.' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(loginSchema, 'input') })
  @ApiResponse({ status: 204 })
  @ApiResponse({ status: 401, description: 'Invalid username or password' })
  async login(
    @Body(zod(loginSchema)) body: LoginInput,
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<void> {
    if (this.env.AUTH_MODE !== 'session') throw new NotFoundException();
    await this.local.login(body, request, response);
  }

  @Public()
  @Get('oidc/login')
  @ApiOperation({ summary: 'Start single sign-on (redirects to the identity provider)' })
  @ApiResponse({ status: 302 })
  async oidcLogin(@Query('returnTo') returnTo: unknown, @Res() response: Response): Promise<void> {
    if (this.env.AUTH_MODE !== 'session') throw new NotFoundException();
    await this.oidc.startLogin(returnTo, response);
  }

  @Public()
  @Get('oidc/callback')
  @ApiExcludeEndpoint()
  async oidcCallback(@Req() request: Request, @Res() response: Response): Promise<void> {
    if (this.env.AUTH_MODE !== 'session' || !(await this.oidc.enabled())) {
      throw new NotFoundException();
    }
    await this.oidc.handleCallback(request, response);
  }

  @Public()
  @SkipCsrf()
  @Post('oidc/backchannel-logout')
  @ApiOperation({ summary: 'OpenID Connect back-channel logout (called by the identity provider)' })
  async backchannelLogout(
    @Body() body: unknown,
    @Res({ passthrough: true }) response: Response,
  ): Promise<{ error?: string }> {
    if (this.env.AUTH_MODE !== 'session' || !(await this.oidc.enabled())) {
      throw new NotFoundException();
    }
    response.setHeader('Cache-Control', 'no-store');
    const token =
      typeof body === 'object' && body !== null
        ? (body as Record<string, unknown>)['logout_token']
        : undefined;
    if (await this.oidc.backchannelLogout(token)) {
      response.status(HttpStatus.OK);
      return {};
    }
    response.status(HttpStatus.BAD_REQUEST);
    return { error: 'invalid_request' };
  }

  @Get('me')
  @AllowPendingPasswordChange()
  @ApiOperation({ summary: 'The signed-in user' })
  @ApiResponse({ status: 200, schema: openApiSchema(currentUserSchema) })
  me(@CurrentPrincipal() principal: Principal): CurrentUserDto {
    // The guard already refuses API tokens here: a token is not a user.
    if (principal.provider === 'token') throw new ForbiddenException();
    return {
      id: principal.userId,
      username: principal.label,
      displayName: principal.displayName ?? principal.label,
      email: principal.email ?? null,
      provider: principal.provider,
      isPlatformAdmin: principal.isPlatformAdmin,
      mustChangePassword: principal.mustChangePassword ?? false,
    };
  }

  @Post('logout')
  @AllowPendingPasswordChange()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Sign out. For single sign-on, also returns the identity provider logout URL.',
  })
  @ApiHeader(CSRF)
  @ApiResponse({ status: 200, schema: openApiSchema(logoutResultSchema) })
  async logout(
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res({ passthrough: true }) response: Response,
  ): Promise<LogoutResultDto> {
    this.sessions.clearCookie(response);
    if (!principal.sessionId) return { redirectUrl: null };
    const session = await this.sessions.revoke(principal.sessionId);
    await this.audit.record({
      principal,
      action: 'user.logout',
      targetType: 'user',
      ...(principal.userId ? { targetId: principal.userId } : {}),
      details: { provider: principal.provider },
      request,
    });
    return { redirectUrl: session ? await this.oidc.endSessionUrl(session) : null };
  }

  @Post('password')
  @AllowPendingPasswordChange()
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Change your own password (local accounts)' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(changePasswordSchema, 'input') })
  @ApiResponse({ status: 204 })
  async changePassword(
    @CurrentPrincipal() principal: Principal,
    @Body(zod(changePasswordSchema)) body: ChangePasswordInput,
    @Req() request: Request,
  ): Promise<void> {
    await this.local.changePassword(principal, body, request);
  }
}
