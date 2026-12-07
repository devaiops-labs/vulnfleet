import { Controller, Get, Inject, Param, Query, Req, Res } from '@nestjs/common';
import { ApiOperation, ApiProduces, ApiResponse, ApiTags } from '@nestjs/swagger';
import {
  clusterDashboardSchema,
  dashboardFilterSchema,
  imageListTotalsSchema,
  vulnerabilityListTotalsSchema,
  type DashboardFilter,
  type ImageListTotals,
  type VulnerabilityListTotals,
  filterOptionsSchema,
  findingExportQuerySchema,
  findingListQuerySchema,
  findingListSchema,
  imageListQuerySchema,
  imageListSchema,
  imageSummarySchema,
  overviewQuerySchema,
  overviewSchema,
  trendQuerySchema,
  trendSchema,
  vulnerabilityDetailSchema,
  vulnerabilityListQuerySchema,
  vulnerabilityListSchema,
  type ClusterDashboard,
  type FilterOptions,
  type FindingDto,
  type FindingExportQuery,
  type FindingListQuery,
  type ImageListQuery,
  type ImageSummary,
  type Overview,
  type OverviewQuery,
  type Paginated,
  type Trend,
  type TrendQuery,
  type VulnerabilityDetail,
  type VulnerabilityListQuery,
  type VulnerabilitySummary,
} from '@vulnfleet/shared';
import type { Request, Response } from 'express';
import { AccessScopeService } from '../access/access-scope.service.js';
import { AuditService } from '../audit/audit.service.js';
import { CurrentPrincipal } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { csvRow } from './csv.js';
import { DashboardService, toFindingDto } from './dashboard.service.js';

const CSV_COLUMNS = [
  'cluster',
  'namespace',
  'resource_kind',
  'resource_name',
  'container',
  'image',
  'vulnerability_id',
  'severity',
  'score',
  'package',
  'ecosystem',
  'package_purl',
  'installed_version',
  'fixed_version',
  'fix_available',
  'title',
  'link',
  'published_at',
  'last_modified_at',
  'os',
  'scanned_at',
] as const;

/**
 * Dashboard queries for any authenticated user. Every handler resolves the caller's
 * AccessScope first; data outside it is invisible, including in totals and exports.
 */
@ApiTags('dashboard')
@Controller()
export class DashboardController {
  constructor(
    @Inject(DashboardService) private readonly dashboard: DashboardService,
    @Inject(AccessScopeService) private readonly access: AccessScopeService,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  @Get('overview')
  @ApiOperation({
    summary: 'Totals and per-cluster summary of everything in scope, or of one cluster',
  })
  @ApiResponse({ status: 200, schema: openApiSchema(overviewSchema) })
  @ApiResponse({ status: 404, description: 'clusterId is not a cluster in scope' })
  async overview(
    @Query(zod(overviewQuerySchema)) query: OverviewQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Overview> {
    return this.dashboard.overview(await this.access.resolve(principal), query);
  }

  @Get('clusters/:id')
  @ApiOperation({ summary: 'Cluster summary with its namespaces' })
  @ApiResponse({ status: 200, schema: openApiSchema(clusterDashboardSchema) })
  async cluster(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
  ): Promise<ClusterDashboard> {
    return this.dashboard.cluster(await this.access.resolve(principal), id);
  }

  @Get('findings')
  @ApiOperation({ summary: 'Findings (one CVE in one package of one workload), filtered' })
  @ApiResponse({ status: 200, schema: openApiSchema(findingListSchema) })
  async findings(
    @Query(zod(findingListQuerySchema)) query: FindingListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<FindingDto>> {
    return this.dashboard.findings(await this.access.resolve(principal), query);
  }

  @Get('findings/export.csv')
  @ApiOperation({ summary: 'CSV export of the findings that match the filters' })
  @ApiProduces('text/csv')
  @ApiResponse({ status: 422, description: 'More rows than EXPORT_MAX_ROWS' })
  async exportFindings(
    @Query(zod(findingExportQuerySchema)) query: FindingExportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const scope = await this.access.resolve(principal);
    const batches = await this.dashboard.exportFindings(scope, query);
    const date = new Date().toISOString().slice(0, 10);
    response.status(200);
    response.setHeader('Content-Type', 'text/csv; charset=utf-8');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="vulnfleet-findings-${date}.csv"`,
    );
    response.setHeader('Cache-Control', 'no-store');
    // UTF-8 BOM so spreadsheet tools detect the encoding.
    response.write(`\uFEFF${csvRow(CSV_COLUMNS)}`);
    let rows = 0;
    try {
      for await (const batch of batches) {
        const chunk = batch
          .map(toFindingDto)
          .map((f) =>
            csvRow([
              f.clusterName,
              f.namespace,
              f.resourceKind,
              f.resourceName,
              f.containerName,
              f.image,
              f.vulnerabilityId,
              f.severity,
              f.score,
              f.packageName,
              f.packageEcosystem,
              f.packagePurl,
              f.installedVersion,
              f.fixedVersion,
              f.hasFix ? 'yes' : 'no',
              f.title,
              f.primaryLink,
              f.publishedAt,
              f.lastModifiedAt,
              f.os,
              f.scannedAt,
            ]),
          )
          .join('');
        rows += batch.length;
        if (!response.write(chunk)) {
          await new Promise<void>((resolve) => response.once('drain', resolve));
        }
      }
      response.end();
    } catch (error) {
      // Headers are already sent: abort the transfer so the file is visibly incomplete.
      response.destroy(error instanceof Error ? error : new Error(String(error)));
      throw error;
    }
    await this.audit.record({
      principal,
      action: 'findings.exported',
      targetType: 'findings',
      details: { filters: query, rows },
      request,
    });
  }

  @Get('vulnerabilities')
  @ApiOperation({ summary: 'Search vulnerabilities (CVE ids, titles, packages) in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(vulnerabilityListSchema) })
  async vulnerabilities(
    @Query(zod(vulnerabilityListQuerySchema)) query: VulnerabilityListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<VulnerabilitySummary>> {
    return this.dashboard.vulnerabilities(await this.access.resolve(principal), query);
  }

  // Declared before vulnerabilities/:id, which would otherwise take "totals" as an id.
  @Get('vulnerabilities/totals')
  @ApiOperation({ summary: 'Counters of every vulnerability matching the filters, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(vulnerabilityListTotalsSchema) })
  async vulnerabilityTotals(
    @Query(zod(dashboardFilterSchema)) filter: DashboardFilter,
    @CurrentPrincipal() principal: Principal,
  ): Promise<VulnerabilityListTotals> {
    return this.dashboard.vulnerabilityListTotals(await this.access.resolve(principal), filter);
  }

  @Get('vulnerabilities/:id')
  @ApiOperation({ summary: 'A vulnerability and where it occurs, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(vulnerabilityDetailSchema) })
  async vulnerability(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
  ): Promise<VulnerabilityDetail> {
    return this.dashboard.vulnerability(await this.access.resolve(principal), id);
  }

  @Get('images')
  @ApiOperation({ summary: 'Images and their vulnerabilities, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(imageListSchema) })
  async images(
    @Query(zod(imageListQuerySchema)) query: ImageListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<ImageSummary>> {
    return this.dashboard.images(await this.access.resolve(principal), query);
  }

  @Get('images/totals')
  @ApiOperation({ summary: 'Counters of every image matching the filters, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(imageListTotalsSchema) })
  async imageTotals(
    @Query(zod(dashboardFilterSchema)) filter: DashboardFilter,
    @CurrentPrincipal() principal: Principal,
  ): Promise<ImageListTotals> {
    return this.dashboard.imageListTotals(await this.access.resolve(principal), filter);
  }

  @Get('images/:id')
  @ApiOperation({ summary: 'One image and its vulnerability totals, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(imageSummarySchema) })
  async image(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
  ): Promise<ImageSummary> {
    return this.dashboard.image(await this.access.resolve(principal), id);
  }

  @Get('trends')
  @ApiOperation({ summary: 'Daily totals for trend charts, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(trendSchema) })
  async trend(
    @Query(zod(trendQuerySchema)) query: TrendQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Trend> {
    return this.dashboard.trend(await this.access.resolve(principal), query);
  }

  @Get('filter-options')
  @ApiOperation({ summary: 'Clusters and namespaces available as filters, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(filterOptionsSchema) })
  async filterOptions(@CurrentPrincipal() principal: Principal): Promise<FilterOptions> {
    return this.dashboard.filterOptions(await this.access.resolve(principal));
  }
}
