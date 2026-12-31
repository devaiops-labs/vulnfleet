import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Param,
  Patch,
  Post,
  Put,
  Query,
  Req,
} from '@nestjs/common';
import { ApiBody, ApiHeader, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { Request } from 'express';
import {
  adminVulnerabilitySettingsSchema,
  createNamespaceExclusionSchema,
  createSuppressionSchema,
  namespaceExclusionListQuerySchema,
  namespaceExclusionListSchema,
  namespaceExclusionSchema,
  updateNamespaceExclusionSchema,
  type CreateNamespaceExclusionInput,
  type NamespaceExclusionDto,
  type NamespaceExclusionListDto,
  type NamespaceExclusionListQuery,
  type UpdateNamespaceExclusionInput,
  suppressionListQuerySchema,
  suppressionListSchema,
  suppressionSchema,
  updateSuppressionSchema,
  updateVulnerabilitySettingsSchema,
  vulnerabilitySettingsSchema,
  type AdminVulnerabilitySettingsDto,
  type CreateSuppressionInput,
  type SuppressionDto,
  type SuppressionListDto,
  type SuppressionListQuery,
  type UpdateSuppressionInput,
  type UpdateVulnerabilitySettingsInput,
  type VulnerabilitySettingsDto,
} from '@vulnfleet/shared';
import { AllowApiToken, CurrentPrincipal, PlatformAdminOnly } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { SettingsService } from './settings.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

/** For every signed-in user: the dashboard shows only the counted severities. */
@ApiTags('settings')
@AllowApiToken()
@Controller('settings')
export class SettingsController {
  constructor(@Inject(SettingsService) private readonly settings: SettingsService) {}

  @Get('vulnerabilities')
  @ApiOperation({ summary: 'Counted severities' })
  @ApiResponse({ status: 200, schema: openApiSchema(vulnerabilitySettingsSchema) })
  vulnerabilities(): Promise<VulnerabilitySettingsDto> {
    return this.settings.vulnerabilitySettings();
  }
}

@ApiTags('admin: settings')
@PlatformAdminOnly()
@Controller('admin/settings')
export class AdminSettingsController {
  constructor(@Inject(SettingsService) private readonly settings: SettingsService) {}

  @Get('vulnerabilities')
  @ApiOperation({ summary: 'Counted severities and how many clusters still apply them' })
  @ApiResponse({ status: 200, schema: openApiSchema(adminVulnerabilitySettingsSchema) })
  get(): Promise<AdminVulnerabilitySettingsDto> {
    return this.settings.adminVulnerabilitySettings();
  }

  @Put('vulnerabilities')
  @ApiOperation({ summary: 'Change the counted severities (applied by the collector)' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateVulnerabilitySettingsSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(adminVulnerabilitySettingsSchema) })
  update(
    @Body(zod(updateVulnerabilitySettingsSchema)) body: UpdateVulnerabilitySettingsInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<AdminVulnerabilitySettingsDto> {
    return this.settings.updateVulnerabilitySettings(body, { principal, request });
  }
}

@ApiTags('admin: settings')
@PlatformAdminOnly()
@Controller('admin/suppressions')
export class SuppressionsController {
  constructor(@Inject(SettingsService) private readonly settings: SettingsService) {}

  @Get()
  @ApiOperation({ summary: 'List vulnerability suppressions' })
  @ApiResponse({ status: 200, schema: openApiSchema(suppressionListSchema) })
  list(
    @Query(zod(suppressionListQuerySchema)) query: SuppressionListQuery,
  ): Promise<SuppressionListDto> {
    return this.settings.listSuppressions(query);
  }

  @Post()
  @ApiOperation({ summary: 'Suppress a vulnerability until a date, everywhere or in one scope' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(createSuppressionSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(suppressionSchema) })
  create(
    @Body(zod(createSuppressionSchema)) body: CreateSuppressionInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<SuppressionDto> {
    return this.settings.createSuppression(body, { principal, request });
  }

  @Patch(':id')
  @ApiOperation({ summary: 'Change the expiry or description of a suppression' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateSuppressionSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(suppressionSchema) })
  update(
    @Param('id') id: string,
    @Body(zod(updateSuppressionSchema)) body: UpdateSuppressionInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<SuppressionDto> {
    return this.settings.updateSuppression(id, body, { principal, request });
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Remove a suppression: the vulnerability is counted again' })
  @ApiHeader(CSRF)
  delete(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    return this.settings.deleteSuppression(id, { principal, request });
  }
}

@ApiTags('admin: settings')
@PlatformAdminOnly()
@Controller('admin/namespace-exclusions')
export class NamespaceExclusionsController {
  constructor(@Inject(SettingsService) private readonly settings: SettingsService) {}

  @Get()
  @ApiOperation({ summary: 'List namespaces excluded from the reports' })
  @ApiResponse({ status: 200, schema: openApiSchema(namespaceExclusionListSchema) })
  list(
    @Query(zod(namespaceExclusionListQuerySchema)) query: NamespaceExclusionListQuery,
  ): Promise<NamespaceExclusionListDto> {
    return this.settings.listNamespaceExclusions(query);
  }

  @Post()
  @ApiOperation({
    summary: 'Exclude a namespace from the reports, in one cluster or in every cluster',
  })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(createNamespaceExclusionSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(namespaceExclusionSchema) })
  create(
    @Body(zod(createNamespaceExclusionSchema)) body: CreateNamespaceExclusionInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<NamespaceExclusionDto> {
    return this.settings.createNamespaceExclusion(body, { principal, request });
  }

  @Patch(':id')
  @ApiOperation({ summary: 'Change the description of a namespace exclusion' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateNamespaceExclusionSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(namespaceExclusionSchema) })
  update(
    @Param('id') id: string,
    @Body(zod(updateNamespaceExclusionSchema)) body: UpdateNamespaceExclusionInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<NamespaceExclusionDto> {
    return this.settings.updateNamespaceExclusion(id, body, { principal, request });
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Remove a namespace exclusion: the namespace is reported again' })
  @ApiHeader(CSRF)
  delete(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<void> {
    return this.settings.deleteNamespaceExclusion(id, { principal, request });
  }
}
