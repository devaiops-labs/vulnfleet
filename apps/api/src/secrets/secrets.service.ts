import { Inject, Injectable, NotFoundException } from '@nestjs/common';
import {
  secretFilterOptionsSchema,
  secretFindingListSchema,
  secretFindingTotalsSchema,
  secretImageListSchema,
  secretOverviewSchema,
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
  type SecretSeverityCounts,
  type SecretStatusResponse,
} from '@vulnfleet/shared';
import type { AccessScope } from '../access/access-scope.js';
import type { Principal } from '../auth/principal.js';
import { BrandingService } from '../branding/branding.service.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { ExportTooLargeError } from '../dashboard/dashboard.service.js';
import { imageReference } from '../dashboard/image-reference.js';
import { renderSecretReportPdf, type SecretReportImage } from './secret-report-pdf.js';
import {
  SecretsRepository,
  type SecretFindingRow,
  type SecretImageRow,
  type SeverityCountsRow,
} from './secrets.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function bySeverity(row: SeverityCountsRow | undefined): SecretSeverityCounts {
  return {
    CRITICAL: row?.critical ?? 0,
    HIGH: row?.high ?? 0,
    MEDIUM: row?.medium ?? 0,
    LOW: row?.low ?? 0,
    UNKNOWN: row?.unknown ?? 0,
  };
}

export function toSecretFindingDto(row: SecretFindingRow): SecretFindingDto {
  return {
    id: row.id,
    severity: row.severity,
    ruleId: row.ruleId,
    title: row.title,
    category: row.category,
    target: row.target,
    match: row.match,
    clusterId: row.clusterId,
    clusterName: row.clusterName,
    namespace: row.namespace,
    resourceKind: row.resourceKind,
    resourceName: row.resourceName,
    containerName: row.containerName,
    imageId: row.imageId,
    image: imageReference(row),
    digest: row.digest,
    scannedAt: row.reportUpdatedAt.toISOString(),
  };
}

function toSecretImageDto(row: SecretImageRow): SecretImageDto {
  return {
    id: row.id,
    reference: imageReference(row),
    registry: row.registry,
    repository: row.repository,
    tag: row.tag,
    digest: row.digest,
    secrets: row.secrets,
    bySeverity: bySeverity(row),
    rules: row.rules,
    workloads: row.workloads,
    clusters: row.clusters,
    scanner: row.scanner,
    scannedAt: row.scannedAt.toISOString(),
  };
}

/** Exposed Secrets area (docs/adr/0023). Every method answers 404 when it is disabled. */
@Injectable()
export class SecretsService {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(SecretsRepository) private readonly repository: SecretsRepository,
    @Inject(BrandingService) private readonly branding: BrandingService,
  ) {}

  private assertEnabled(): void {
    if (!this.env.SECRETS_ENABLED) throw new NotFoundException('Exposed secrets are disabled');
  }

  async status(scope: AccessScope): Promise<SecretStatusResponse> {
    if (!this.env.SECRETS_ENABLED) return { enabled: false, clusters: [] };
    const rows = await this.repository.clusters(scope);
    return secretStatusResponseSchema.parse({
      enabled: true,
      clusters: rows.map((row) => ({
        id: row.id,
        name: row.name,
        displayName: row.displayName,
        status: row.secretStatus,
        error: row.secretError,
        syncedAt: row.secretSyncedAt?.toISOString() ?? null,
        reports: row.reports,
      })),
    });
  }

  async overview(scope: AccessScope, filter: SecretLocationQuery): Promise<SecretOverview> {
    this.assertEnabled();
    const data = await this.repository.overview(scope, filter);
    const totals = data.totals;
    return secretOverviewSchema.parse({
      totals: {
        secrets: totals?.secrets ?? 0,
        rules: totals?.rules ?? 0,
        images: totals?.images ?? 0,
        workloads: totals?.workloads ?? 0,
        scannedWorkloads: data.scannedWorkloads,
        namespaces: totals?.namespaces ?? 0,
        clusters: totals?.clusters ?? 0,
      },
      bySeverity: bySeverity(totals),
      byCategory: data.byCategory,
      topRules: data.topRules,
      topImages: data.topImages.map((row) => ({
        id: row.id,
        reference: imageReference(row),
        secrets: row.secrets,
        workloads: row.workloads,
        bySeverity: bySeverity(row),
      })),
      topNamespaces: data.topNamespaces.map((row) => ({
        clusterId: row.clusterId,
        clusterName: row.clusterName,
        namespace: row.namespace,
        secrets: row.secrets,
        bySeverity: bySeverity(row),
      })),
    });
  }

  async findings(
    scope: AccessScope,
    query: SecretFindingListQuery,
  ): Promise<Paginated<SecretFindingDto>> {
    this.assertEnabled();
    const { rows, total } = await this.repository.listFindings(scope, query);
    return secretFindingListSchema.parse({
      items: rows.map(toSecretFindingDto),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  async totals(scope: AccessScope, filter: SecretFilter): Promise<SecretFindingTotals> {
    this.assertEnabled();
    const row = await this.repository.totals(scope, filter);
    return secretFindingTotalsSchema.parse({
      secrets: row?.secrets ?? 0,
      rules: row?.rules ?? 0,
      images: row?.images ?? 0,
      workloads: row?.workloads ?? 0,
      bySeverity: bySeverity(row),
    });
  }

  async filterOptions(
    scope: AccessScope,
    filter: SecretLocationQuery,
  ): Promise<SecretFilterOptions> {
    this.assertEnabled();
    return secretFilterOptionsSchema.parse(await this.repository.filterOptions(scope, filter));
  }

  /** Refuses exports above EXPORT_MAX_ROWS before streaming anything. */
  async exportFindings(
    scope: AccessScope,
    query: SecretFindingExportQuery,
  ): Promise<AsyncGenerator<SecretFindingRow[]>> {
    this.assertEnabled();
    const total = await this.repository.countFindings(scope, query);
    const max = this.env.EXPORT_MAX_ROWS;
    if (total > max) {
      throw new ExportTooLargeError(
        `The export would have ${String(total)} rows; the limit is ${String(max)}. Narrow the filters.`,
      );
    }
    return this.repository.exportFindings(scope, query);
  }

  async images(
    scope: AccessScope,
    query: SecretImageListQuery,
  ): Promise<Paginated<SecretImageDto>> {
    this.assertEnabled();
    const { rows, total } = await this.repository.listImages(scope, query);
    return secretImageListSchema.parse({
      items: rows.map(toSecretImageDto),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  /**
   * The exposed secrets of one image in scope, also when its reports found none. 404 unless
   * a visible exposed secret report scanned it.
   */
  async image(scope: AccessScope, imageId: string): Promise<SecretImageDto> {
    this.assertEnabled();
    if (!UUID.test(imageId)) throw new NotFoundException('Image not found');
    const { rows } = await this.repository.listImages(scope, {
      page: 1,
      pageSize: 1,
      sort: '-severity',
      imageId,
      exposedOnly: false,
    });
    const row = rows[0];
    if (!row) throw new NotFoundException('Image not found');
    return toSecretImageDto(row);
  }

  /**
   * The exposed secrets of one namespace of one cluster as a PDF (docs/adr/0022,
   * docs/adr/0023): every image, workload, and secret, masked. A cluster outside the scope
   * is 404; more secrets than EXPORT_MAX_ROWS is 422.
   */
  async reportPdf(
    scope: AccessScope,
    query: SecretReportQuery,
    principal: Principal,
    now = new Date(),
  ): Promise<{ filename: string; pdf: Buffer; images: number; secrets: number }> {
    this.assertEnabled();
    const found = (await this.repository.clusters(scope)).find(
      (entry) => entry.id === query.clusterId,
    );
    if (!found) throw new NotFoundException('Cluster not found');
    const filter = { clusterId: query.clusterId, namespace: query.namespace };
    const total = await this.repository.countFindings(scope, filter);
    if (total > this.env.EXPORT_MAX_ROWS) {
      throw new ExportTooLargeError(
        `The report would have ${String(total)} exposed secrets; the limit is ${String(this.env.EXPORT_MAX_ROWS)}.`,
      );
    }
    const [imagePage, workloads, brand, logo] = await Promise.all([
      this.repository.listImages(scope, {
        ...filter,
        page: 1,
        pageSize: 10_000,
        sort: '-severity',
        exposedOnly: false,
      }),
      this.repository.workloads(scope, filter),
      this.branding.get(),
      this.branding.pdfLogo(),
    ]);
    const secretsByImage = new Map<string, SecretFindingDto[]>();
    for await (const batch of this.repository.exportFindings(scope, {
      ...filter,
      sort: '-severity',
    })) {
      for (const row of batch) {
        const list = secretsByImage.get(row.imageId) ?? [];
        list.push(toSecretFindingDto(row));
        secretsByImage.set(row.imageId, list);
      }
    }
    const workloadsByImage = new Map<string, string[]>();
    for (const row of workloads) {
      const list = workloadsByImage.get(row.imageId) ?? [];
      list.push(
        `${row.resourceKind} ${row.resourceName}${row.containerName ? ` (${row.containerName})` : ''}`,
      );
      workloadsByImage.set(row.imageId, list);
    }
    const images: SecretReportImage[] = imagePage.rows.map((row) => ({
      image: toSecretImageDto(row),
      workloads: workloadsByImage.get(row.id) ?? [],
      secrets: (secretsByImage.get(row.id) ?? []).sort(compareSecrets),
    }));
    const pdf = await renderSecretReportPdf({
      productName: brand.productName,
      tagline: brand.tagline,
      accentColor: brand.accentColor,
      logo,
      namespace: query.namespace,
      generatedAt: now,
      author: principal.label,
      scannedWorkloads: workloads.length,
      images,
    });
    const day = now.toISOString().slice(0, 10);
    // The namespace is the project; the cluster is not part of the name.
    return {
      filename: `vulnfleet-exposed-secrets-${query.namespace}-${day}.pdf`,
      pdf,
      images: images.filter((entry) => entry.secrets.length > 0).length,
      secrets: total,
    };
  }
}

const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 } as const;

/** Most severe first, then by rule, file, and workload. */
export function compareSecrets(a: SecretFindingDto, b: SecretFindingDto): number {
  return (
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    a.ruleId.localeCompare(b.ruleId) ||
    a.target.localeCompare(b.target) ||
    a.resourceName.localeCompare(b.resourceName) ||
    a.id.localeCompare(b.id)
  );
}
