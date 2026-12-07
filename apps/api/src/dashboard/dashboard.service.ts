import {
  Inject,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import {
  clusterDashboardSchema,
  filterOptionsSchema,
  findingListSchema,
  imageListSchema,
  imageListTotalsSchema,
  overviewSchema,
  trendSchema,
  vulnerabilityDetailSchema,
  vulnerabilityListSchema,
  vulnerabilityListTotalsSchema,
  type ClusterDashboard,
  type DashboardFilter,
  type ImageListTotals,
  type VulnerabilityListTotals,
  type ClusterSummary,
  type FilterOptions,
  type FindingDto,
  type FindingExportQuery,
  type FindingListQuery,
  type ImageListQuery,
  type Overview,
  type OverviewQuery,
  type Paginated,
  type ImageSummary,
  type Trend,
  type TrendQuery,
  type VulnerabilityDetail,
  type VulnerabilityListQuery,
  type VulnerabilitySummary,
  type VulnerabilityTotals,
} from '@vulnfleet/shared';
import { narrowToCluster, type AccessScope } from '../access/access-scope.js';
import { TtlCache } from '../common/ttl-cache.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import {
  DashboardRepository,
  type ClusterRow,
  type ClusterTotalsRow,
  type FindingRow,
  type SeverityTotalsRow,
  type VulnerabilityRow,
} from './dashboard.repository.js';
import { imageReference } from './image-reference.js';

const VULNERABILITY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class ExportTooLargeError extends UnprocessableEntityException {}

function totals(row: SeverityTotalsRow | undefined, unique: number): VulnerabilityTotals {
  return {
    occurrences: row?.occurrences ?? 0,
    uniqueVulnerabilities: unique,
    fixable: row?.fixable ?? 0,
    bySeverity: {
      CRITICAL: row?.critical ?? 0,
      HIGH: row?.high ?? 0,
      MEDIUM: row?.medium ?? 0,
      LOW: row?.low ?? 0,
      UNKNOWN: row?.unknown ?? 0,
    },
  };
}

export function toFindingDto(row: FindingRow): FindingDto {
  return {
    id: row.id,
    clusterId: row.clusterId,
    clusterName: row.clusterName,
    namespace: row.namespace,
    resourceKind: row.resourceKind,
    resourceName: row.resourceName,
    containerName: row.containerName,
    imageId: row.imageId,
    image: imageReference(row),
    vulnerabilityId: row.vulnerabilityId,
    title: row.title,
    severity: row.severity,
    score: row.score,
    packageName: row.packageName,
    packageEcosystem: row.packageEcosystem,
    packagePurl: row.packagePurl,
    installedVersion: row.installedVersion,
    fixedVersion: row.fixedVersion,
    hasFix: row.hasFix,
    target: row.target,
    primaryLink: row.primaryLink,
    publishedAt: row.publishedAt?.toISOString() ?? null,
    lastModifiedAt: row.lastModifiedAt?.toISOString() ?? null,
    os: osLabel(row.osFamily, row.osName),
    scannedAt: row.reportUpdatedAt.toISOString(),
  };
}

/** "redhat 9.9"; null when Trivy reported no operating system. */
export function osLabel(family: string | null, name: string | null): string | null {
  const label = [family, name].filter((part) => part !== null && part !== '').join(' ');
  return label === '' ? null : label;
}

function toVulnerabilitySummary(row: VulnerabilityRow): VulnerabilitySummary {
  return { ...row, publishedAt: row.publishedAt?.toISOString() ?? null };
}

@Injectable()
export class DashboardService {
  /** Unique-CVE trend points per scope and filter, for two minutes (docs/adr/0013). */
  private readonly trendUniqueCache = new TtlCache<Map<string, number>>(120_000, 500);

  constructor(
    @Inject(DashboardRepository) private readonly repository: DashboardRepository,
    @Inject(ENV) private readonly env: Env,
  ) {}

  private summarize(
    cluster: ClusterRow,
    row: ClusterTotalsRow | undefined,
    unique: number,
    now: Date,
  ): ClusterSummary {
    const last = cluster.lastSuccessfulSyncAt;
    return {
      id: cluster.id,
      name: cluster.name,
      displayName: cluster.displayName,
      lastSuccessfulSyncAt: last ? last.toISOString() : null,
      lastSyncStatus: cluster.lastSyncStatus,
      stale: !last || now.getTime() - last.getTime() > cluster.syncIntervalSeconds * 3_000,
      reports: row?.reports ?? 0,
      namespaces: row?.namespaces ?? 0,
      totals: totals(row, unique),
    };
  }

  async overview(
    scope: AccessScope,
    query: OverviewQuery = {},
    now = new Date(),
  ): Promise<Overview> {
    if (query.clusterId) {
      // One cluster: the same overview over the caller's grants inside that cluster.
      const [cluster] = await this.repository.visibleClusters(scope, query.clusterId);
      if (!cluster) throw new NotFoundException('Cluster not found');
      scope = narrowToCluster(scope, query.clusterId);
    }
    const [clusters, byCluster, uniqueByCluster, uniqueAll, counts, top] = await Promise.all([
      this.repository.visibleClusters(scope),
      this.repository.totalsByCluster(scope),
      this.repository.uniqueVulnerabilitiesByCluster(scope),
      this.repository.uniqueVulnerabilities(scope, 'none'),
      this.repository.reportAndImageCounts(scope),
      this.repository.topNamespaces(scope, 5),
    ]);
    const rows = new Map(byCluster.map((row) => [row.clusterId, row]));
    const sum = byCluster.reduce<SeverityTotalsRow>(
      (acc, row) => ({
        occurrences: acc.occurrences + row.occurrences,
        fixable: acc.fixable + row.fixable,
        critical: acc.critical + row.critical,
        high: acc.high + row.high,
        medium: acc.medium + row.medium,
        low: acc.low + row.low,
        unknown: acc.unknown + row.unknown,
      }),
      { occurrences: 0, fixable: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    );
    return overviewSchema.parse({
      totals: totals(sum, uniqueAll.get('') ?? 0),
      reports: counts.reports,
      images: counts.images,
      clusters: clusters.map((cluster) =>
        this.summarize(cluster, rows.get(cluster.id), uniqueByCluster.get(cluster.id) ?? 0, now),
      ),
      topNamespaces: top.map((row) => {
        const t = totals(row, 0);
        return {
          clusterId: row.clusterId,
          clusterName: row.clusterName,
          namespace: row.namespace,
          occurrences: t.occurrences,
          bySeverity: t.bySeverity,
        };
      }),
    });
  }

  async cluster(scope: AccessScope, id: string, now = new Date()): Promise<ClusterDashboard> {
    if (!UUID.test(id)) throw new NotFoundException('Cluster not found');
    const [cluster] = await this.repository.visibleClusters(scope, id);
    if (!cluster) throw new NotFoundException('Cluster not found');
    const [byCluster, byNamespace, uniqueByNamespace, uniqueAll] = await Promise.all([
      this.repository.totalsByCluster(scope, { clusterId: id }),
      this.repository.totalsByNamespace(scope, id),
      this.repository.uniqueVulnerabilities(scope, 'namespace', { clusterId: id }),
      this.repository.uniqueVulnerabilities(scope, 'none', { clusterId: id }),
    ]);
    return clusterDashboardSchema.parse({
      cluster: this.summarize(cluster, byCluster[0], uniqueAll.get('') ?? 0, now),
      namespaces: byNamespace.map((row) => ({
        clusterId: id,
        namespace: row.namespace,
        reports: row.reports,
        images: row.images,
        totals: totals(row, uniqueByNamespace.get(row.namespace) ?? 0),
      })),
    });
  }

  async findings(scope: AccessScope, query: FindingListQuery): Promise<Paginated<FindingDto>> {
    const { rows, total } = await this.repository.listFindings(scope, query);
    return findingListSchema.parse({
      items: rows.map(toFindingDto),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  /** Refuses exports above maxRows (EXPORT_MAX_ROWS) before streaming anything. */
  async exportFindings(
    scope: AccessScope,
    query: FindingExportQuery,
    maxRows = this.env.EXPORT_MAX_ROWS,
    what = 'The export',
  ): Promise<AsyncGenerator<FindingRow[]>> {
    const total = await this.repository.countFindings(scope, query);
    if (total > maxRows) {
      throw new ExportTooLargeError(
        `${what} would have ${String(total)} rows; the limit is ${String(maxRows)}. Narrow the filters.`,
      );
    }
    return this.repository.exportFindings(scope, query);
  }

  async vulnerabilities(
    scope: AccessScope,
    query: VulnerabilityListQuery,
  ): Promise<Paginated<VulnerabilitySummary>> {
    const { rows, total } = await this.repository.listVulnerabilities(scope, query);
    return vulnerabilityListSchema.parse({
      items: rows.map(toVulnerabilitySummary),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  /** 404 unless the vulnerability affects something in scope: existence is not disclosed. */
  async vulnerability(scope: AccessScope, id: string): Promise<VulnerabilityDetail> {
    if (!VULNERABILITY_ID.test(id)) throw new NotFoundException('Vulnerability not found');
    const [summary, catalog, affected, affectedPackages] = await Promise.all([
      this.repository.listVulnerabilities(scope, {
        page: 1,
        pageSize: 1,
        sort: '-severity',
        vulnerabilityId: id,
      }),
      this.repository.vulnerabilityCatalog(id),
      this.repository.affectedBy(scope, id),
      this.repository.affectedPackages(scope, id),
    ]);
    const row = summary.rows[0];
    if (!row || !catalog) throw new NotFoundException('Vulnerability not found');
    return vulnerabilityDetailSchema.parse({
      ...toVulnerabilitySummary(row),
      description: catalog.description,
      primaryLink: catalog.primaryLink,
      publishedAt: catalog.publishedAt?.toISOString() ?? null,
      lastModifiedAt: catalog.lastModifiedAt?.toISOString() ?? null,
      affected,
      affectedPackages,
    });
  }

  async vulnerabilityListTotals(
    scope: AccessScope,
    filter: DashboardFilter,
  ): Promise<VulnerabilityListTotals> {
    const rows = await this.repository.vulnerabilityListTotals(scope, filter);
    const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
    let fixable = 0;
    let occurrences = 0;
    for (const row of rows) {
      bySeverity[row.severity] += row.vulnerabilities;
      fixable += row.fixable;
      occurrences += row.occurrences;
    }
    return vulnerabilityListTotalsSchema.parse({
      uniqueVulnerabilities: Object.values(bySeverity).reduce((sum, n) => sum + n, 0),
      bySeverity,
      fixable,
      occurrences,
    });
  }

  async imageListTotals(scope: AccessScope, filter: DashboardFilter): Promise<ImageListTotals> {
    const { totals: row, unique } = await this.repository.imageListTotals(scope, filter);
    return imageListTotalsSchema.parse({
      images: row?.images ?? 0,
      workloads: row?.workloads ?? 0,
      totals: totals(row, unique),
    });
  }

  /** One image with its totals in scope. 404 unless a report in scope uses it. */
  async image(scope: AccessScope, id: string): Promise<ImageSummary> {
    if (!UUID.test(id)) throw new NotFoundException('Image not found');
    const page = await this.images(scope, { page: 1, pageSize: 1, sort: '-severity', imageId: id });
    const image = page.items[0];
    if (!image) throw new NotFoundException('Image not found');
    return image;
  }

  async images(
    scope: AccessScope,
    query: ImageListQuery & { imageId?: string },
  ): Promise<Paginated<ImageSummary>> {
    const { rows, total } = await this.repository.listImages(scope, query);
    const unique = await this.repository.uniqueVulnerabilitiesByImage(
      scope,
      rows.map((row) => row.id),
      query,
    );
    return imageListSchema.parse({
      items: rows.map((row) => ({
        id: row.id,
        reference: imageReference(row),
        registry: row.registry,
        repository: row.repository,
        tag: row.tag,
        digest: row.digest,
        os: osLabel(row.osFamily, row.osName),
        osEosl: row.osEosl,
        scanner: [row.scannerName, row.scannerVersion].filter(Boolean).join(' ') || null,
        scannedAt: row.scannedAt?.toISOString() ?? null,
        workloads: row.workloads,
        clusters: row.clusters,
        totals: totals(row, unique.get(row.id) ?? 0),
      })),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  async trend(scope: AccessScope, query: TrendQuery, now = new Date()): Promise<Trend> {
    const to = now.toISOString().slice(0, 10);
    const fromDate = new Date(`${to}T00:00:00Z`);
    fromDate.setUTCDate(fromDate.getUTCDate() - (query.days - 1));
    const from = fromDate.toISOString().slice(0, 10);
    // Unique counts are the expensive part for partial scopes; points are daily and move
    // only when a cluster syncs, so a short cache is shared by users with the same scope.
    // The key is the effective scope, never the user: a changed grant is a different key.
    // Applying new vulnerability settings changes the counts: it is part of the key too.
    const policy = await this.repository.appliedPolicyKey();
    const key = JSON.stringify([
      scope,
      query.clusterId ?? null,
      query.namespace ?? null,
      from,
      policy,
    ]);
    const [rows, unique] = await Promise.all([
      this.repository.trendTotals(scope, query, from),
      this.trendUniqueCache.get(key, () => this.repository.trendUnique(scope, query, from)),
    ]);
    return trendSchema.parse({
      from,
      to,
      points: rows.map((row) => {
        const point = totals(row, 0);
        return {
          date: row.date,
          occurrences: point.occurrences,
          fixable: point.fixable,
          bySeverity: point.bySeverity,
          uniqueVulnerabilities: unique.get(row.date) ?? (row.occurrences === 0 ? 0 : null),
        };
      }),
    });
  }

  async filterOptions(scope: AccessScope): Promise<FilterOptions> {
    const [clusters, namespaces] = await Promise.all([
      this.repository.visibleClusters(scope),
      this.repository.filterNamespaces(scope),
    ]);
    return filterOptionsSchema.parse({
      clusters: clusters.map(({ id, name, displayName }) => ({ id, name, displayName })),
      namespaces,
    });
  }
}
