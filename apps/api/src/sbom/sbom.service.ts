import { gunzipSync } from 'node:zlib';
import { Inject, Injectable, NotFoundException } from '@nestjs/common';
import {
  sbomComponentListSchema,
  sbomImageListSchema,
  sbomOverviewSchema,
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
import type { AccessScope } from '../access/access-scope.js';
import type { Principal } from '../auth/principal.js';
import { BrandingService } from '../branding/branding.service.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { osLabel, ExportTooLargeError } from '../dashboard/dashboard.service.js';
import { imageReference } from '../dashboard/image-reference.js';
import { renderSbomReportPdf } from './sbom-report-pdf.js';
import { SbomRepository, type SbomComponentRow, type SbomImageRow } from './sbom.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function toSbomComponentDto(row: SbomComponentRow): SbomComponentDto {
  return {
    id: row.id,
    name: row.name,
    group: row.group,
    version: row.version,
    type: row.type,
    ecosystem: row.ecosystem,
    purl: row.purl,
    licenses: row.licenses ?? [],
    imageId: row.imageId,
    image: imageReference(row),
    digest: row.digest,
    workloads: row.workloads,
    clusters: row.clusters,
    vulnerabilities: row.vulnerabilities,
  };
}

function toSbomImageDto(row: SbomImageRow): SbomImageDto {
  return {
    id: row.id,
    reference: imageReference(row),
    registry: row.registry,
    repository: row.repository,
    tag: row.tag,
    digest: row.digest,
    os: osLabel(row.osFamily, row.osName),
    components: row.componentCount,
    dependencies: row.dependencyCount,
    licenses: row.licenses,
    workloads: row.workloads,
    clusters: row.clusters,
    specVersion: row.specVersion,
    scanner: [row.scannerName, row.scannerVersion].filter(Boolean).join(' ') || null,
    bomBytes: row.bomBytes,
    scannedAt: row.scannedAt.toISOString(),
  };
}

/** File name for a download: letters, digits, dots, dashes, and underscores only. */
export function bomFileName(repository: string, tag: string): string {
  const base = `${repository.split('/').pop() ?? 'image'}${tag ? `-${tag}` : ''}`;
  const safe = base.replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 100) || 'image';
  return `${safe}.cdx.json`;
}

/** SBOM area (docs/adr/0021). Every method is refused with 404 when SBOM is disabled. */
@Injectable()
export class SbomService {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(SbomRepository) private readonly repository: SbomRepository,
    @Inject(BrandingService) private readonly branding: BrandingService,
  ) {}

  private assertEnabled(): void {
    if (!this.env.SBOM_ENABLED) throw new NotFoundException('SBOM reports are disabled');
  }

  async status(scope: AccessScope): Promise<SbomStatusResponse> {
    if (!this.env.SBOM_ENABLED) return { enabled: false, clusters: [] };
    const rows = await this.repository.clusters(scope);
    return sbomStatusResponseSchema.parse({
      enabled: true,
      clusters: rows.map((row) => ({
        id: row.id,
        name: row.name,
        displayName: row.displayName,
        status: row.sbomStatus,
        error: row.sbomError,
        syncedAt: row.sbomSyncedAt?.toISOString() ?? null,
        reports: row.reports,
      })),
    });
  }

  async overview(scope: AccessScope, filter: SbomFilter): Promise<SbomOverview> {
    this.assertEnabled();
    const [data, largest] = await Promise.all([
      this.repository.overview(scope, filter),
      // Same location filters as the rest of the overview; its search does not apply.
      this.repository.listImages(scope, {
        ...filter,
        q: undefined,
        page: 1,
        pageSize: 5,
        sort: '-components',
      }),
    ]);
    return sbomOverviewSchema.parse({
      totals: {
        images: data.images.images,
        workloads: data.images.workloads,
        clusters: data.clusters,
        components: data.components.components,
        uniqueComponents: data.components.unique,
        licenses: data.licenses,
      },
      byType: data.byType,
      byLicense: data.byLicense,
      withoutLicense: data.components.withoutLicense,
      topComponents: data.top,
      byEcosystem: data.byEcosystem,
      largestImages: largest.rows.map(toSbomImageDto).map((image) => ({
        id: image.id,
        reference: image.reference,
        components: image.components,
        workloads: image.workloads,
      })),
    });
  }

  /**
   * The complete SBOM of one namespace of one cluster as a PDF (docs/adr/0022): every
   * image, the workloads that run it, and every component. A cluster or namespace outside
   * the scope is 404; more components than EXPORT_MAX_ROWS is 422.
   */
  async reportPdf(
    scope: AccessScope,
    query: SbomReportQuery,
    principal: Principal,
    now = new Date(),
  ): Promise<{ filename: string; pdf: Buffer; images: number; components: number }> {
    this.assertEnabled();
    const found = (await this.repository.clusters(scope)).find(
      (entry) => entry.id === query.clusterId,
    );
    if (!found) throw new NotFoundException('Cluster not found');
    const filter = { clusterId: query.clusterId, namespace: query.namespace };
    const total = await this.repository.countComponents(scope, filter);
    if (total > this.env.EXPORT_MAX_ROWS) {
      throw new ExportTooLargeError(
        `The report would have ${String(total)} components; the limit is ${String(this.env.EXPORT_MAX_ROWS)}.`,
      );
    }
    const [imagePage, workloads, brand, logo] = await Promise.all([
      this.repository.listImages(scope, {
        ...filter,
        page: 1,
        pageSize: 10_000,
        sort: 'reference',
      }),
      this.repository.workloads(scope, filter),
      this.branding.get(),
      this.branding.pdfLogo(),
    ]);
    const byImage = new Map<string, SbomComponentDto[]>();
    for await (const batch of this.repository.exportComponents(scope, {
      ...filter,
      sort: 'name',
    })) {
      for (const row of batch) {
        const list = byImage.get(row.imageId) ?? [];
        list.push(toSbomComponentDto(row));
        byImage.set(row.imageId, list);
      }
    }
    const workloadsBySbom = new Map<string, string[]>();
    for (const row of workloads) {
      const list = workloadsBySbom.get(row.imageSbomId) ?? [];
      list.push(
        `${row.resourceKind} ${row.resourceName}${row.containerName ? ` (${row.containerName})` : ''}`,
      );
      workloadsBySbom.set(row.imageSbomId, list);
    }
    const images = imagePage.rows.map((row) => ({
      image: toSbomImageDto(row),
      workloads: workloadsBySbom.get(row.imageSbomId) ?? [],
      components: (byImage.get(row.id) ?? []).sort(
        (a, b) =>
          a.name.localeCompare(b.name) ||
          (a.group ?? '').localeCompare(b.group ?? '') ||
          a.version.localeCompare(b.version),
      ),
    }));
    const pdf = await renderSbomReportPdf({
      productName: brand.productName,
      tagline: brand.tagline,
      accentColor: brand.accentColor,
      logo,
      namespace: query.namespace,
      generatedAt: now,
      author: principal.label,
      images,
    });
    const day = now.toISOString().slice(0, 10);
    // The namespace is the software; the cluster is not part of the name.
    return {
      filename: `vulnfleet-sbom-${query.namespace || 'cluster-scoped'}-${day}.pdf`,
      pdf,
      images: images.length,
      components: total,
    };
  }

  async components(
    scope: AccessScope,
    query: SbomComponentListQuery,
  ): Promise<Paginated<SbomComponentDto>> {
    this.assertEnabled();
    const { rows, total } = await this.repository.listComponents(scope, query);
    return sbomComponentListSchema.parse({
      items: rows.map(toSbomComponentDto),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  /** Refuses exports above EXPORT_MAX_ROWS before streaming anything. */
  async exportComponents(
    scope: AccessScope,
    query: SbomComponentExportQuery,
  ): Promise<AsyncGenerator<SbomComponentRow[]>> {
    this.assertEnabled();
    const total = await this.repository.countComponents(scope, query);
    const max = this.env.EXPORT_MAX_ROWS;
    if (total > max) {
      throw new ExportTooLargeError(
        `The export would have ${String(total)} rows; the limit is ${String(max)}. Narrow the filters.`,
      );
    }
    return this.repository.exportComponents(scope, query);
  }

  async images(
    scope: AccessScope,
    query: SbomImageListQuery & { imageId?: string },
  ): Promise<Paginated<SbomImageDto>> {
    this.assertEnabled();
    const { rows, total } = await this.repository.listImages(scope, query);
    return sbomImageListSchema.parse({
      items: rows.map(toSbomImageDto),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  /** The SBOM of one image in scope. 404 unless a visible SBOM report uses it. */
  async image(scope: AccessScope, imageId: string): Promise<SbomImageDto> {
    this.assertEnabled();
    if (!UUID.test(imageId)) throw new NotFoundException('SBOM not found');
    const page = await this.images(scope, {
      page: 1,
      pageSize: 1,
      sort: '-components',
      imageId,
    });
    const image = page.items[0];
    if (!image) throw new NotFoundException('SBOM not found');
    return image;
  }

  /** The CycloneDX JSON document of an image, as the Trivy Operator reported it. */
  async cycloneDx(
    scope: AccessScope,
    imageId: string,
  ): Promise<{ fileName: string; json: Buffer }> {
    this.assertEnabled();
    if (!UUID.test(imageId)) throw new NotFoundException('SBOM not found');
    const row = await this.repository.bomOfImage(scope, imageId);
    if (!row) throw new NotFoundException('SBOM not found');
    return { fileName: bomFileName(row.repository, row.tag), json: gunzipSync(row.bomGzip) };
  }
}
