import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Post,
  Put,
  Req,
} from '@nestjs/common';
import { ApiBody, ApiHeader, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { Request } from 'express';
import {
  adminSsoSettingsSchema,
  ssoTestResultSchema,
  testSsoConnectionSchema,
  updateSsoSettingsSchema,
  type AdminSsoSettingsDto,
  type SsoTestResultDto,
  type TestSsoConnectionInput,
  type UpdateSsoSettingsInput,
} from '@vulnfleet/shared';
import { CurrentPrincipal, PlatformAdminOnly } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { SsoSettingsService } from './sso-settings.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

@ApiTags('admin: settings')
@PlatformAdminOnly()
@Controller('admin/settings/sso')
export class AdminSsoController {
  constructor(@Inject(SsoSettingsService) private readonly sso: SsoSettingsService) {}

  @Get()
  @ApiOperation({
    summary: 'Single sign-on settings, supported provider types, and the URLs to register',
  })
  @ApiResponse({ status: 200, schema: openApiSchema(adminSsoSettingsSchema) })
  get(): Promise<AdminSsoSettingsDto> {
    return this.sso.adminView();
  }

  @Put()
  @ApiOperation({
    summary:
      'Save the single sign-on settings. Enabling runs the connection test first. ' +
      'The client secret is write-only: omit it to keep the stored one.',
  })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateSsoSettingsSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(adminSsoSettingsSchema) })
  @ApiResponse({ status: 422, description: 'Invalid settings or failed connection test' })
  update(
    @Body(zod(updateSsoSettingsSchema)) body: UpdateSsoSettingsInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<AdminSsoSettingsDto> {
    return this.sso.update(body, { principal, request });
  }

  @Post('test')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Test a provider without saving: discovery document and client credentials',
  })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(testSsoConnectionSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(ssoTestResultSchema) })
  test(
    @Body(zod(testSsoConnectionSchema)) body: TestSsoConnectionInput,
  ): Promise<SsoTestResultDto> {
    return this.sso.test(body);
  }

  @Delete()
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Remove the provider: single sign-on stops and its sessions end' })
  @ApiHeader(CSRF)
  remove(@CurrentPrincipal() principal: Principal, @Req() request: Request): Promise<void> {
    return this.sso.remove({ principal, request });
  }
}
