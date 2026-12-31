import { Controller, Get, Inject, Param, Query, Req, Res } from '@nestjs/common';
import { ApiOperation, ApiProduces, ApiResponse, ApiTags } from '@nestjs/swagger';
import {
  secretFilterOptionsSchema,
  secretFilterSchema,
  secretFindingExportQuerySchema,
  secretFindingListQuerySchema,
  secretFindingListSchema,
  secretFindingTotalsSchema,
  secretImageListQuerySchema,
  secretImageListSchema,
  secretImageSchema,
  secretLocationQuerySchema,
  secretOverviewSchema,
  secretReportQuerySchema,
  secretStatusResponseSchema,
  type Paginated,
  type SecretFilter,
  type SecretFilterOptions,
  type SecretFindingDto,
  type SecretFindingExportQuery,
  type SecretFindingListQuery,
  type SecretFindingTotals,
  type SecretImageDto,
  type SecretImageListQuery,
  type SecretLocationQuery,
  type SecretOverview,
  type SecretReportQuery,
  type SecretStatusResponse,
} from '@vulnfleet/shared';
import type { Request, Response } from 'express';
import { AccessScopeService } from '../access/access-scope.service.js';
import { AuditService } from '../audit/audit.service.js';
import { AllowApiToken, CurrentPrincipal } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { sendPdf } from '../common/pdf.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { SECRET_CSV_HEADER, secretCsvRow } from './secrets-csv.js';
import { SecretsService, toSecretFindingDto } from './secrets.service.js';

/**
 * Exposed Secrets area for any authenticated user (docs/adr/0023). Like the dashboard, every
 * handler resolves the caller's AccessScope first; data outside it is invisible. Secret
 * values are never returned: `match` is masked by the collector.
 */
@ApiTags('secrets')
@AllowApiToken()
@Controller('secrets')
export class SecretsController {
  constructor(
    @Inject(SecretsService) private readonly secrets: SecretsService,
    @Inject(AccessScopeService) private readonly access: AccessScopeService,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  @Get('status')
  @ApiOperation({
    summary: 'Whether exposed secrets are enabled, and their state in each cluster in scope',
  })
  @ApiResponse({ status: 200, schema: openApiSchema(secretStatusResponseSchema) })
  async status(@CurrentPrincipal() principal: Principal): Promise<SecretStatusResponse> {
    return this.secrets.status(await this.access.resolve(principal));
  }

  @Get('overview')
  @ApiOperation({ summary: 'Totals, severities, categories, rules, images, and namespaces' })
  @ApiResponse({ status: 200, schema: openApiSchema(secretOverviewSchema) })
  @ApiResponse({ status: 404, description: 'Exposed secrets are disabled' })
  async overview(
    @Query(zod(secretLocationQuerySchema)) filter: SecretLocationQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<SecretOverview> {
    return this.secrets.overview(await this.access.resolve(principal), filter);
  }

  @Get('filter-options')
  @ApiOperation({ summary: 'Categories and rules of the exposed secrets in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(secretFilterOptionsSchema) })
  async filterOptions(
    @Query(zod(secretLocationQuerySchema)) filter: SecretLocationQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<SecretFilterOptions> {
    return this.secrets.filterOptions(await this.access.resolve(principal), filter);
  }

  @Get('report.pdf')
  @ApiOperation({
    summary: 'The exposed secrets of one namespace of one cluster (masked), as a PDF',
  })
  @ApiProduces('application/pdf')
  @ApiResponse({
    status: 404,
    description: 'Exposed secrets are disabled, or the cluster is not in scope',
  })
  @ApiResponse({ status: 422, description: 'More secrets than EXPORT_MAX_ROWS' })
  async reportPdf(
    @Query(zod(secretReportQuerySchema)) query: SecretReportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const scope = await this.access.resolve(principal);
    const report = await this.secrets.reportPdf(scope, query, principal);
    // Audited before the response ends, so the record exists once the download does.
    await this.audit.record({
      principal,
      action: 'report.downloaded',
      targetType: 'secrets',
      details: {
        format: 'pdf',
        clusterId: query.clusterId,
        namespace: query.namespace,
        images: report.images,
        // Not "secrets": the audit service redacts keys that name a secret.
        findings: report.secrets,
        bytes: report.pdf.length,
      },
      request,
    });
    sendPdf(response, report.filename, report.pdf);
  }

  @Get('findings')
  @ApiOperation({ summary: 'Exposed secrets (one per rule match in a file of an image), masked' })
  @ApiResponse({ status: 200, schema: openApiSchema(secretFindingListSchema) })
  async findings(
    @Query(zod(secretFindingListQuerySchema)) query: SecretFindingListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<SecretFindingDto>> {
    return this.secrets.findings(await this.access.resolve(principal), query);
  }

  @Get('findings/totals')
  @ApiOperation({ summary: 'Counters of every exposed secret that matches the filters' })
  @ApiResponse({ status: 200, schema: openApiSchema(secretFindingTotalsSchema) })
  async totals(
    @Query(zod(secretFilterSchema)) filter: SecretFilter,
    @CurrentPrincipal() principal: Principal,
  ): Promise<SecretFindingTotals> {
    return this.secrets.totals(await this.access.resolve(principal), filter);
  }

  @Get('findings/export.csv')
  @ApiOperation({ summary: 'CSV export of the exposed secrets that match the filters (masked)' })
  @ApiProduces('text/csv')
  @ApiResponse({ status: 422, description: 'More rows than EXPORT_MAX_ROWS' })
  async exportFindings(
    @Query(zod(secretFindingExportQuerySchema)) query: SecretFindingExportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const batches = await this.secrets.exportFindings(await this.access.resolve(principal), query);
    const date = new Date().toISOString().slice(0, 10);
    response.status(200);
    response.setHeader('Content-Type', 'text/csv; charset=utf-8');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="vulnfleet-exposed-secrets-${date}.csv"`,
    );
    response.setHeader('Cache-Control', 'no-store');
    response.write(SECRET_CSV_HEADER);
    let rows = 0;
    try {
      for await (const batch of batches) {
        const chunk = batch.map(toSecretFindingDto).map(secretCsvRow).join('');
        rows += batch.length;
        if (!response.write(chunk)) {
          await new Promise<void>((resolve) => response.once('drain', resolve));
        }
      }
      // Audited before the response ends, so the record exists once the download does.
      await this.audit.record({
        principal,
        action: 'secrets.exported',
        targetType: 'secret_findings',
        details: { filters: query, rows },
        request,
      });
      response.end();
    } catch (error) {
      response.destroy(error instanceof Error ? error : new Error(String(error)));
      throw error;
    }
  }

  @Get('images')
  @ApiOperation({ summary: 'Images with exposed secrets, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(secretImageListSchema) })
  async images(
    @Query(zod(secretImageListQuerySchema)) query: SecretImageListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<SecretImageDto>> {
    return this.secrets.images(await this.access.resolve(principal), query);
  }

  @Get('images/:id')
  @ApiOperation({ summary: 'The exposed secrets summary of one scanned image, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(secretImageSchema) })
  @ApiResponse({ status: 404, description: 'No exposed secret report of this image in scope' })
  async image(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
  ): Promise<SecretImageDto> {
    return this.secrets.image(await this.access.resolve(principal), id);
  }
}
