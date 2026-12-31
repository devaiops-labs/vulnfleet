import { Controller, Get, Inject, Param, Query, Req, Res } from '@nestjs/common';
import { ApiOperation, ApiProduces, ApiResponse, ApiTags } from '@nestjs/swagger';
import {
  sbomComponentExportQuerySchema,
  sbomComponentListQuerySchema,
  sbomComponentListSchema,
  sbomFilterSchema,
  sbomImageListQuerySchema,
  sbomImageListSchema,
  sbomImageSchema,
  sbomOverviewSchema,
  sbomReportQuerySchema,
  sbomStatusResponseSchema,
  type Paginated,
  type SbomComponentDto,
  type SbomComponentExportQuery,
  type SbomComponentListQuery,
  type SbomFilter,
  type SbomImageDto,
  type SbomImageListQuery,
  type SbomOverview,
  type SbomReportQuery,
  type SbomStatusResponse,
} from '@vulnfleet/shared';
import type { Request, Response } from 'express';
import { AccessScopeService } from '../access/access-scope.service.js';
import { AuditService } from '../audit/audit.service.js';
import { AllowApiToken, CurrentPrincipal } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { sendPdf } from '../common/pdf.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { SBOM_COMPONENT_CSV_HEADER, sbomComponentCsvRow } from './sbom-csv.js';
import { SbomService, toSbomComponentDto } from './sbom.service.js';

/**
 * SBOM area for any authenticated user (docs/adr/0021). Like the dashboard, every handler
 * resolves the caller's AccessScope first; data outside it is invisible.
 */
@ApiTags('sbom')
@AllowApiToken()
@Controller('sbom')
export class SbomController {
  constructor(
    @Inject(SbomService) private readonly sbom: SbomService,
    @Inject(AccessScopeService) private readonly access: AccessScopeService,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  @Get('status')
  @ApiOperation({ summary: 'Whether SBOM is enabled, and its state in each cluster in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(sbomStatusResponseSchema) })
  async status(@CurrentPrincipal() principal: Principal): Promise<SbomStatusResponse> {
    return this.sbom.status(await this.access.resolve(principal));
  }

  @Get('overview')
  @ApiOperation({ summary: 'Totals, types, licenses, and most used components, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(sbomOverviewSchema) })
  @ApiResponse({ status: 404, description: 'SBOM is disabled' })
  async overview(
    @Query(zod(sbomFilterSchema)) filter: SbomFilter,
    @CurrentPrincipal() principal: Principal,
  ): Promise<SbomOverview> {
    return this.sbom.overview(await this.access.resolve(principal), filter);
  }

  @Get('report.pdf')
  @ApiOperation({
    summary:
      'The complete SBOM of one namespace of one cluster (every image and component), as a PDF',
  })
  @ApiProduces('application/pdf')
  @ApiResponse({ status: 404, description: 'SBOM is disabled, or the cluster is not in scope' })
  @ApiResponse({ status: 422, description: 'More components than EXPORT_MAX_ROWS' })
  async reportPdf(
    @Query(zod(sbomReportQuerySchema)) query: SbomReportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const scope = await this.access.resolve(principal);
    const report = await this.sbom.reportPdf(scope, query, principal);
    // Audited before the response ends, so the record exists once the download does.
    await this.audit.record({
      principal,
      action: 'report.downloaded',
      targetType: 'sbom',
      details: {
        format: 'pdf',
        clusterId: query.clusterId,
        namespace: query.namespace,
        images: report.images,
        components: report.components,
        bytes: report.pdf.length,
      },
      request,
    });
    sendPdf(response, report.filename, report.pdf);
  }

  @Get('components')
  @ApiOperation({ summary: 'Components (one per component, version, and image), filtered' })
  @ApiResponse({ status: 200, schema: openApiSchema(sbomComponentListSchema) })
  async components(
    @Query(zod(sbomComponentListQuerySchema)) query: SbomComponentListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<SbomComponentDto>> {
    return this.sbom.components(await this.access.resolve(principal), query);
  }

  @Get('components/export.csv')
  @ApiOperation({ summary: 'CSV export of the components that match the filters' })
  @ApiProduces('text/csv')
  @ApiResponse({ status: 422, description: 'More rows than EXPORT_MAX_ROWS' })
  async exportComponents(
    @Query(zod(sbomComponentExportQuerySchema)) query: SbomComponentExportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const batches = await this.sbom.exportComponents(await this.access.resolve(principal), query);
    const date = new Date().toISOString().slice(0, 10);
    response.status(200);
    response.setHeader('Content-Type', 'text/csv; charset=utf-8');
    response.setHeader(
      'Content-Disposition',
      `attachment; filename="vulnfleet-sbom-components-${date}.csv"`,
    );
    response.setHeader('Cache-Control', 'no-store');
    response.write(SBOM_COMPONENT_CSV_HEADER);
    let rows = 0;
    try {
      for await (const batch of batches) {
        const chunk = batch.map(toSbomComponentDto).map(sbomComponentCsvRow).join('');
        rows += batch.length;
        if (!response.write(chunk)) {
          await new Promise<void>((resolve) => response.once('drain', resolve));
        }
      }
      // Audited before the response ends, so the record exists once the download does.
      await this.audit.record({
        principal,
        action: 'sbom.exported',
        targetType: 'sbom_components',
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
  @ApiOperation({ summary: 'Images with an SBOM, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(sbomImageListSchema) })
  async images(
    @Query(zod(sbomImageListQuerySchema)) query: SbomImageListQuery,
    @CurrentPrincipal() principal: Principal,
  ): Promise<Paginated<SbomImageDto>> {
    return this.sbom.images(await this.access.resolve(principal), query);
  }

  @Get('images/:id')
  @ApiOperation({ summary: 'The SBOM summary of one image, in scope' })
  @ApiResponse({ status: 200, schema: openApiSchema(sbomImageSchema) })
  @ApiResponse({ status: 404, description: 'No SBOM of this image in scope' })
  async image(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
  ): Promise<SbomImageDto> {
    return this.sbom.image(await this.access.resolve(principal), id);
  }

  @Get('images/:id/cyclonedx.json')
  @ApiOperation({ summary: 'The CycloneDX JSON document of one image, as reported' })
  @ApiProduces('application/vnd.cyclonedx+json')
  @ApiResponse({ status: 404, description: 'No SBOM of this image in scope' })
  async cycloneDx(
    @Param('id') id: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const { fileName, json } = await this.sbom.cycloneDx(await this.access.resolve(principal), id);
    response.status(200);
    response.setHeader('Content-Type', 'application/vnd.cyclonedx+json; charset=utf-8');
    response.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
    response.setHeader('Cache-Control', 'no-store');
    await this.audit.record({
      principal,
      action: 'sbom.downloaded',
      targetType: 'image',
      targetId: id,
      request,
    });
    response.end(json);
  }
}
