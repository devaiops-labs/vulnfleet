import { Controller, Get, Inject, Param, Query, Req, Res } from '@nestjs/common';
import { ApiOperation, ApiProduces, ApiResponse, ApiTags } from '@nestjs/swagger';
import {
  configAuditFilterOptionsSchema,
  configAuditFilterSchema,
  configAuditFindingExportQuerySchema,
  configAuditFindingListQuerySchema,
  configAuditFindingListSchema,
  configAuditFindingTotalsSchema,
  configAuditLocationQuerySchema,
  configAuditOverviewSchema,
  configAuditReportQuerySchema,
  configAuditResourceListQuerySchema,
  configAuditResourceListSchema,
  configAuditResourceSchema,
  configAuditStatusResponseSchema,
  type ConfigAuditFilter,
  type ConfigAuditFilterOptions,
  type ConfigAuditFindingDto,
  type ConfigAuditFindingExportQuery,
  type ConfigAuditFindingListQuery,
  type ConfigAuditFindingTotals,
  type ConfigAuditLocationQuery,
  type ConfigAuditOverview,
  type ConfigAuditReportQuery,
  type ConfigAuditResourceDto,
  type ConfigAuditResourceListQuery,
  type ConfigAuditStatusResponse,
  type Paginated,
} from '@vulnfleet/shared';
import type { Request, Response } from 'express';
import { AccessScopeService } from '../access/access-scope.service.js';
import { AuditService } from '../audit/audit.service.js';
import { AllowApiToken, CurrentPrincipal } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { sendPdf } from '../common/pdf.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { CONFIG_AUDIT_CSV_HEADER, configAuditCsvRow } from './config-audit-csv.js';
import { ConfigAuditService, toConfigAuditFindingDto } from './config-audit.service.js';

/**
 * Config Audit area for any authenticated user (docs/adr/0024). Like the dashboard, every
 * handler resolves the caller's AccessScope first; data outside it is invisible.
 */
@ApiTags('config-audit')
@AllowApiToken()
@Controller('config-audit')
export class ConfigAuditController {
  constructor(
    @Inject(ConfigAuditService) private readonly configAudit: ConfigAuditService,
    @Inject(AccessScopeService) private readonly access: AccessScopeService,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  @Get('status')
  @ApiOperation({
    summary: 'Whether config audit is enabled, and its state in each cluster in scope',
  })
  @ApiResponse({ status: 200, schema: openApiSchema(configAuditStatusResponseSchema) })
  async status(@CurrentPrincipal() principal: Principal): Promise<ConfigAuditStatusResponse> {
    return this.configAudit.status(await this.access.resolve(principal));
  }

  @Get('overview')
  @ApiOperation({ summary: 'Totals, severities, kinds, checks, resources, and namespaces' })
  @ApiResponse({ status: 200, schema: openApiSchema(configAuditOverviewSchema) })
  @ApiResponse({ status: 404, description: 'Config audit is disabled' })
  async overview(
    @Query(zod(configAuditLocationQuerySchema)) filter: ConfigAuditLocationQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<ConfigAuditOverview> {
    return this.configAudit.overview(await this.access.resolve(principal), filter);
  }

  @Get('filter-options')
  @ApiOperation({ summary: 'Categories, checks, and resource kinds of the failed checks in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(configAuditFilterOptionsSchema) })
  async filterOptions(
    @Query(zod(configAuditLocationQuerySchema)) filter: ConfigAuditLocationQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<ConfigAuditFilterOptions> {
    return this.configAudit.filterOptions(await this.access.resolve(principal), filter);
  }

  @Get('report.pdf')
  @ApiOperation({ summary: 'The config audit of one namespace of one cluster, as a PDF' })
  @ApiProduces('application/pdf')
  @ApiResponse({
    status: 404,
    description: 'Config audit is disabled, or the cluster is not in scope',
  })
  @ApiResponse({ status: 422, description: 'More failed checks than EXPORT_MAX_ROWS' })
  async reportPdf(
    @Query(zod(configAuditReportQuerySchema)) query: ConfigAuditReportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const scope = await this.access.resolve(principal);
    const report = await this.configAudit.reportPdf(scope, query, principal);
    // Audited before the response ends, so the record exists once the download does.
    await this.audit.record({
      principal,
      action: 'report.downloaded',
      targetType: 'config_audit',
      details: {
        format: 'pdf',
        clusterId: query.clusterId,
        namespace: query.namespace,
        resources: report.resources,
        findings: report.failedChecks,
        bytes: report.pdf.length,
      },
      request,
    });
    sendPdf(response, report.filename, report.pdf);
  }

  @Get('findings')
  @ApiOperation({ summary: 'Failed checks (one per check that failed on a resource)' })
  @ApiResponse({ status: 200, schema: openApiSchema(configAuditFindingListSchema) })
  async findings(
    @Query(zod(configAuditFindingListQuerySchema)) query: ConfigAuditFindingListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<ConfigAuditFindingDto>> {
    return this.configAudit.findings(await this.access.resolve(principal), query);
  }

  @Get('findings/totals')
  @ApiOperation({ summary: 'Counters of every failed check that matches the filters' })
  @ApiResponse({ status: 200, schema: openApiSchema(configAuditFindingTotalsSchema) })
  async totals(
    @Query(zod(configAuditFilterSchema)) filter: ConfigAuditFilter,
    @CurrentPrincipal() principal: Principal,
  ): Promise<ConfigAuditFindingTotals> {
    return this.configAudit.totals(await this.access.resolve(principal), filter);
  }

  @Get('findings/export.csv')
  @ApiOperation({ summary: 'CSV export of the failed checks that match the filters' })
  @ApiProduces('text/csv')
  @ApiResponse({ status: 422, description: 'More rows than EXPORT_MAX_ROWS' })
  async exportFindings(
    @Query(zod(configAuditFindingExportQuerySchema)) query: ConfigAuditFindingExportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const batches = await this.configAudit.exportFindings(
      await this.access.resolve(principal),
      query,
    );
    const date = new Date().toISOString().slice(0, 10);
    response.status(200);
    response.setHeader('Content-Type', 'text/csv; charset=utf-8');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="vulnfleet-config-audit-${date}.csv"`,
    );
    response.setHeader('Cache-Control', 'no-store');
    response.write(CONFIG_AUDIT_CSV_HEADER);
    let rows = 0;
    try {
      for await (const batch of batches) {
        const chunk = batch.map(toConfigAuditFindingDto).map(configAuditCsvRow).join('');
        rows += batch.length;
        if (!response.write(chunk)) {
          await new Promise<void>((resolve) => response.once('drain', resolve));
        }
      }
      // Audited before the response ends, so the record exists once the download does.
      await this.audit.record({
        principal,
        action: 'config_audit.exported',
        targetType: 'config_audit_findings',
        details: { filters: query, rows },
        request,
      });
      response.end();
    } catch (error) {
      response.destroy(error instanceof Error ? error : new Error(String(error)));
      throw error;
    }
  }

  @Get('resources')
  @ApiOperation({ summary: 'Audited Kubernetes resources, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(configAuditResourceListSchema) })
  async resources(
    @Query(zod(configAuditResourceListQuerySchema)) query: ConfigAuditResourceListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<ConfigAuditResourceDto>> {
    return this.configAudit.resources(await this.access.resolve(principal), query);
  }

  @Get('resources/:id')
  @ApiOperation({ summary: 'The config audit summary of one resource, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(configAuditResourceSchema) })
  @ApiResponse({ status: 404, description: 'No config audit report of this resource in scope' })
  async resource(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
  ): Promise<ConfigAuditResourceDto> {
    return this.configAudit.resource(await this.access.resolve(principal), id);
  }
}
