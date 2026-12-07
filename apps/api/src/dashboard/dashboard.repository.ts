import { Inject, Injectable } from '@nestjs/common';
import {
  parseSort,
  type DashboardFilter,
  type FindingExportQuery,
  type FindingListQuery,
  type ImageListQuery,
  type Severity,
  type TrendQuery,
  type VulnerabilityListQuery,
} from '@vulnfleet/shared';
import type { AccessScope } from '../access/access-scope.js';
import { clusterScopeCondition, scopeCondition } from '../access/scope-sql.js';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

/**
 * Read-only queries behind the dashboard. Every method takes the caller's AccessScope
 * first and ANDs scopeCondition() into each query that touches reports, findings, or
 * snapshots: totals, lists, search, trends, filter options, and exports alike.
 */

export interface SeverityTotalsRow {
  occurrences: number;
  fixable: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}

export interface ClusterRow {
  id: string;
  name: string;
  displayName: string;
  lastSuccessfulSyncAt: Date | null;
  lastSyncStatus: 'RUNNING' | 'SUCCESS' | 'PARTIAL' | 'FAILED' | null;
  syncIntervalSeconds: number;
}

export interface ClusterTotalsRow extends SeverityTotalsRow {
  clusterId: string;
  reports: number;
  namespaces: number;
}

export interface NamespaceTotalsRow extends SeverityTotalsRow {
  namespace: string;
  reports: number;
  images: number;
}

export interface FindingRow {
  id: string;
  clusterId: string;
  clusterName: string;
  namespace: string;
  resourceKind: string;
  resourceName: string;
  containerName: string;
  imageId: string;
  registry: string;
  repository: string;
  tag: string;
  digest: string;
  vulnerabilityId: string;
  title: string | null;
  severity: Severity;
  score: number | null;
  packageName: string;
  packageEcosystem: string | null;
  packagePurl: string | null;
  installedVersion: string;
  fixedVersion: string | null;
  hasFix: boolean;
  target: string | null;
  primaryLink: string | null;
  publishedAt: Date | null;
  lastModifiedAt: Date | null;
  osFamily: string | null;
  osName: string | null;
  reportUpdatedAt: Date;
}

export interface VulnerabilityRow {
  id: string;
  title: string | null;
  severity: Severity;
  score: number | null;
  fixable: boolean;
  occurrences: number;
  clusters: number;
  namespaces: number;
  images: number;
  packages: string[];
  packageCount: number;
  installedVersions: string[];
  fixedVersions: string[];
  primaryLink: string | null;
  publishedAt: Date | null;
}

export interface AffectedPackageRow {
  packageName: string;
  packageEcosystem: string | null;
  installedVersion: string;
  fixedVersion: string | null;
  occurrences: number;
  images: number;
  clusters: number;
}

export interface VulnerabilityCatalogRow {
  id: string;
  title: string | null;
  description: string | null;
  primaryLink: string | null;
  publishedAt: Date | null;
  lastModifiedAt: Date | null;
}

export interface AffectedRow {
  clusterId: string;
  clusterName: string;
  namespace: string;
  occurrences: number;
  images: number;
  fixable: boolean;
}

export interface ImageRow extends SeverityTotalsRow {
  id: string;
  registry: string;
  repository: string;
  tag: string;
  digest: string;
  workloads: number;
  clusters: number;
  osFamily: string | null;
  osName: string | null;
  osEosl: boolean;
  scannerName: string | null;
  scannerVersion: string | null;
  scannedAt: Date | null;
}

export interface VulnerabilityListTotalsRow {
  severity: Severity;
  vulnerabilities: number;
  fixable: number;
  occurrences: number;
}

export interface ImageListTotalsRow extends SeverityTotalsRow {
  images: number;
  workloads: number;
}

export interface TrendRow extends SeverityTotalsRow {
  date: string;
}

const SEVERITY_SUMS = Prisma.sql`
  COALESCE(SUM(r."findingCount"), 0)::int AS occurrences,
  COALESCE(SUM(r."fixableCount"), 0)::int AS fixable,
  COALESCE(SUM(r."criticalCount"), 0)::int AS critical,
  COALESCE(SUM(r."highCount"), 0)::int AS high,
  COALESCE(SUM(r."mediumCount"), 0)::int AS medium,
  COALESCE(SUM(r."lowCount"), 0)::int AS low,
  COALESCE(SUM(r."unknownCount"), 0)::int AS unknown`;

const SEVERITY_COLUMN: Record<Severity, Prisma.Sql> = {
  CRITICAL: Prisma.sql`r."criticalCount"`,
  HIGH: Prisma.sql`r."highCount"`,
  MEDIUM: Prisma.sql`r."mediumCount"`,
  LOW: Prisma.sql`r."lowCount"`,
  UNKNOWN: Prisma.sql`r."unknownCount"`,
};

/**
 * The caller's scope plus what the portal counts (docs/adr/0015, docs/adr/0016,
 * docs/adr/0018): counted findings only (counted severity, no active suppression, current
 * report outside excluded namespaces), and current reports only (an older revision of a
 * workload is superseded; reports in excluded namespaces are left out). Snapshots (d, dv)
 * were written from counted data. Every query in this file goes through it.
 */
export function visible(scope: AccessScope, alias: 'f' | 'r' | 'd' | 'dv'): Prisma.Sql {
  const t = Prisma.raw(alias);
  if (alias === 'f') return Prisma.sql`(${scopeCondition(scope, alias)} AND ${t}.counted)`;
  if (alias === 'r') {
    return Prisma.sql`(${scopeCondition(scope, alias)} AND NOT ${t}.superseded AND NOT ${t}.excluded)`;
  }
  return scopeCondition(scope, alias);
}

/** ILIKE pattern that matches the text literally anywhere. */
export function containsPattern(text: string): string {
  return `%${text.replace(/[\\%_]/g, (char) => `\\${char}`)}%`;
}

const and = (conditions: Prisma.Sql[]) =>
  conditions.length === 0 ? Prisma.sql`TRUE` : Prisma.join(conditions, ' AND ');

/** Cluster and namespace filters on any table alias with those columns. */
function locationConditions(
  tableAlias: 'f' | 'r' | 'd' | 'dv',
  filter: Pick<DashboardFilter, 'clusterId' | 'namespace'>,
): Prisma.Sql[] {
  const t = Prisma.raw(tableAlias);
  const conditions: Prisma.Sql[] = [];
  if (filter.clusterId) conditions.push(Prisma.sql`${t}."clusterId" = ${filter.clusterId}::uuid`);
  if (filter.namespace !== undefined)
    conditions.push(Prisma.sql`${t}.namespace = ${filter.namespace}`);
  return conditions;
}

/**
 * Conditions over findings f alone: image and text filters use subqueries on the small
 * tables, so counts and page selections never join a million findings to reports.
 */
function findingConditions(
  scope: AccessScope,
  filter: DashboardFilter & { vulnerabilityId?: string | undefined; imageId?: string | undefined },
): Prisma.Sql {
  const conditions = [visible(scope, 'f'), ...locationConditions('f', filter)];
  if (filter.severity && filter.severity.length > 0) {
    conditions.push(Prisma.sql`f.severity = ANY(${filter.severity}::"Severity"[])`);
  }
  if (filter.fixable !== undefined) conditions.push(Prisma.sql`f."hasFix" = ${filter.fixable}`);
  if (filter.vulnerabilityId)
    conditions.push(Prisma.sql`f."vulnerabilityId" = ${filter.vulnerabilityId}`);
  if (filter.imageId) {
    conditions.push(Prisma.sql`f."reportId" IN (
      SELECT ir.id FROM vulnerability_reports ir WHERE ir."imageId" = ${filter.imageId}::uuid)`);
  }
  if (filter.q) {
    // CVE id or title, package, workload, or image repository.
    const pattern = containsPattern(filter.q);
    conditions.push(Prisma.sql`(f."packageName" ILIKE ${pattern}
      OR f."vulnerabilityId" IN (
        SELECT qv.id FROM vulnerabilities qv WHERE qv.id ILIKE ${pattern} OR qv.title ILIKE ${pattern})
      OR f."reportId" IN (
        SELECT qr.id FROM vulnerability_reports qr JOIN images qi ON qi.id = qr."imageId"
        WHERE qr."resourceName" ILIKE ${pattern} OR qi.repository ILIKE ${pattern}))`);
  }
  return and(conditions);
}

/**
 * Conditions over current reports r joined to images i, for the image list and its
 * counters: an image matches when one of its reports in scope matches.
 */
function imageConditions(
  scope: AccessScope,
  filter: DashboardFilter & { imageId?: string | undefined },
): Prisma.Sql {
  const conditions = [visible(scope, 'r'), ...locationConditions('r', filter)];
  if (filter.imageId) conditions.push(Prisma.sql`i.id = ${filter.imageId}::uuid`);
  if (filter.severity && filter.severity.length > 0) {
    const any = filter.severity.map((severity) => Prisma.sql`${SEVERITY_COLUMN[severity]} > 0`);
    conditions.push(Prisma.sql`(${Prisma.join(any, ' OR ')})`);
  }
  if (filter.fixable === true) conditions.push(Prisma.sql`r."fixableCount" > 0`);
  if (filter.fixable === false) conditions.push(Prisma.sql`r."findingCount" > r."fixableCount"`);
  if (filter.q) {
    const pattern = containsPattern(filter.q);
    conditions.push(Prisma.sql`(i.repository ILIKE ${pattern} OR i.registry ILIKE ${pattern}
      OR i.tag ILIKE ${pattern} OR r."resourceName" ILIKE ${pattern})`);
  }
  return and(conditions);
}

/** Puts rows fetched by id back in the order of the ids. */
function inOrder<T>(ids: readonly string[], rows: readonly T[], key: (row: T) => string): T[] {
  const byId = new Map(rows.map((row) => [key(row), row]));
  return ids.flatMap((id) => {
    const row = byId.get(id);
    return row ? [row] : [];
  });
}

const FINDINGS_FROM = Prisma.sql`
  FROM findings f
  JOIN vulnerability_reports r ON r.id = f."reportId"
  JOIN images i ON i.id = r."imageId"
  JOIN vulnerabilities v ON v.id = f."vulnerabilityId"`;

/**
 * Package ecosystem: the purl type (pkg:<type>/...), else Trivy's package type
 * (e.g. "jar", "gobinary"), else its class. Lower case.
 */
const ECOSYSTEM = Prisma.sql`lower(COALESCE(substring(f."packagePurl" from '^pkg:([^/]+)/'), f."packageType", f."packageClass"))`;

const FINDING_COLUMNS = Prisma.sql`
  f.id::text AS id, f."clusterId", c.name AS "clusterName", f.namespace,
  r."resourceKind", r."resourceName", r."containerName",
  r."imageId", i.registry, i.repository, i.tag, i.digest,
  f."vulnerabilityId", v.title, f.severity, f.score, f."packageName",
  ${ECOSYSTEM} AS "packageEcosystem", f."packagePurl", f."installedVersion",
  f."fixedVersion", f."hasFix", f.target, v."primaryLink", v."publishedAt", v."lastModifiedAt",
  r."osFamily", r."osName", r."reportUpdatedAt"`;

/** ORDER BY for "field" / "-field". Severity: the enum sorts CRITICAL first, so "-severity" is ASC. */
function orderBy(
  sort: string,
  columns: Record<string, Prisma.Sql>,
  tieBreaker: Prisma.Sql,
  invertedFields: readonly string[] = ['severity'],
): Prisma.Sql {
  const { field, direction } = parseSort(sort);
  const column = columns[field];
  if (!column) throw new Error(`Unsupported sort field: ${field}`);
  const descending = invertedFields.includes(field) ? direction === 'asc' : direction === 'desc';
  return Prisma.sql`ORDER BY ${column} ${Prisma.raw(descending ? 'DESC' : 'ASC')} NULLS LAST, ${tieBreaker}`;
}

@Injectable()
export class DashboardRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  // ─── Clusters and totals ─────────────────────────────────────

  visibleClusters(scope: AccessScope, clusterId?: string): Promise<ClusterRow[]> {
    const byId = clusterId ? Prisma.sql`AND c.id = ${clusterId}::uuid` : Prisma.empty;
    return this.prisma.$queryRaw<ClusterRow[]>`
      SELECT c.id, c.name, c."displayName", c."lastSuccessfulSyncAt", c."lastSyncStatus"::text AS "lastSyncStatus",
             c."syncIntervalSeconds"
      FROM clusters c
      WHERE ${clusterScopeCondition(scope, 'c')} ${byId}
      ORDER BY c."displayName", c.name`;
  }

  totalsByCluster(scope: AccessScope, filter: DashboardFilter = {}): Promise<ClusterTotalsRow[]> {
    return this.prisma.$queryRaw<ClusterTotalsRow[]>`
      SELECT r."clusterId", COUNT(*)::int AS reports, COUNT(DISTINCT r.namespace)::int AS namespaces,
             ${SEVERITY_SUMS}
      FROM vulnerability_reports r
      WHERE ${and([visible(scope, 'r'), ...locationConditions('r', filter)])}
      GROUP BY r."clusterId"`;
  }

  totalsByNamespace(scope: AccessScope, clusterId: string): Promise<NamespaceTotalsRow[]> {
    return this.prisma.$queryRaw<NamespaceTotalsRow[]>`
      SELECT r.namespace, COUNT(*)::int AS reports, COUNT(DISTINCT r."imageId")::int AS images,
             ${SEVERITY_SUMS}
      FROM vulnerability_reports r
      WHERE ${visible(scope, 'r')} AND r."clusterId" = ${clusterId}::uuid
      GROUP BY r.namespace
      ORDER BY r.namespace`;
  }

  async reportAndImageCounts(scope: AccessScope): Promise<{ reports: number; images: number }> {
    const [row] = await this.prisma.$queryRaw<{ reports: number; images: number }[]>`
      SELECT COUNT(*)::int AS reports, COUNT(DISTINCT r."imageId")::int AS images
      FROM vulnerability_reports r
      WHERE ${visible(scope, 'r')}`;
    return row ?? { reports: 0, images: 0 };
  }

  /**
   * Unique vulnerability ids in scope, overall (key '') or per cluster or namespace.
   * Unique counts cannot be summed. COUNT(*) over DISTINCT pairs hashes, where
   * COUNT(DISTINCT) sorts each group: seconds instead of milliseconds at a million rows.
   */
  async uniqueVulnerabilities(
    scope: AccessScope,
    groupBy: 'none' | 'cluster' | 'namespace',
    filter: Pick<DashboardFilter, 'clusterId' | 'namespace'> = {},
  ): Promise<Map<string, number>> {
    const where = and([visible(scope, 'f'), ...locationConditions('f', filter)]);
    if (groupBy === 'none') {
      // One index probe per catalog entry instead of a scan of every finding.
      const [row] = await this.prisma.$queryRaw<{ count: number }[]>`
        SELECT COUNT(*)::int AS count FROM vulnerabilities v
        WHERE EXISTS (SELECT 1 FROM findings f WHERE f."vulnerabilityId" = v.id AND ${where})`;
      return new Map([['', row?.count ?? 0]]);
    }
    const key = groupBy === 'cluster' ? Prisma.sql`f."clusterId"::text` : Prisma.sql`f.namespace`;
    const rows = await this.prisma.$queryRaw<{ key: string; count: number }[]>`
      SELECT d.key, COUNT(*)::int AS count
      FROM (SELECT DISTINCT ${key} AS key, f."vulnerabilityId" FROM findings f WHERE ${where}) d
      GROUP BY d.key`;
    return new Map(rows.map((row) => [row.key, row.count]));
  }

  /**
   * Unique vulnerabilities per cluster. Clusters the caller sees entirely use the count
   * stored by the last sync (daily_cluster_stats, the same set of findings); the others,
   * seen through namespace grants, are counted live within the scope.
   */
  async uniqueVulnerabilitiesByCluster(scope: AccessScope): Promise<Map<string, number>> {
    const whole =
      scope.kind === 'all'
        ? Prisma.sql`TRUE`
        : Prisma.sql`s."clusterId" = ANY(${[...scope.wholeClusterIds]}::uuid[])`;
    const stored =
      scope.kind === 'restricted' && scope.wholeClusterIds.length === 0
        ? []
        : await this.prisma.$queryRaw<{ clusterId: string; count: number }[]>`
            SELECT DISTINCT ON (s."clusterId") s."clusterId", s."uniqueVulnerabilities" AS count
            FROM daily_cluster_stats s
            WHERE ${whole}
            ORDER BY s."clusterId", s.date DESC`;
    const result = new Map(stored.map((row) => [row.clusterId, row.count]));
    const known = [...result.keys()];
    // Everything else in scope: partially visible clusters, and any cluster without a
    // stored count (never synced since the upgrade, or history purged).
    const live = await this.prisma.$queryRaw<{ key: string; count: number }[]>`
      SELECT d.key, COUNT(*)::int AS count
      FROM (SELECT DISTINCT f."clusterId"::text AS key, f."vulnerabilityId" FROM findings f
            WHERE ${visible(scope, 'f')} AND NOT (f."clusterId" = ANY(${known}::uuid[]))) d
      GROUP BY d.key`;
    for (const row of live) result.set(row.key, row.count);
    return result;
  }

  topNamespaces(
    scope: AccessScope,
    limit: number,
  ): Promise<
    (SeverityTotalsRow & { clusterId: string; clusterName: string; namespace: string })[]
  > {
    return this.prisma.$queryRaw`
      SELECT r."clusterId", c.name AS "clusterName", r.namespace, ${SEVERITY_SUMS}
      FROM vulnerability_reports r
      JOIN clusters c ON c.id = r."clusterId"
      WHERE ${visible(scope, 'r')}
      GROUP BY r."clusterId", c.name, r.namespace
      HAVING SUM(r."findingCount") > 0
      ORDER BY ROW(SUM(r."criticalCount"), SUM(r."highCount"), SUM(r."mediumCount"), SUM(r."lowCount")) DESC,
               c.name, r.namespace
      LIMIT ${limit}`;
  }

  filterNamespaces(scope: AccessScope): Promise<{ clusterId: string; namespace: string }[]> {
    return this.prisma.$queryRaw<{ clusterId: string; namespace: string }[]>`
      SELECT DISTINCT r."clusterId", r.namespace
      FROM vulnerability_reports r
      WHERE ${visible(scope, 'r')}
      ORDER BY r."clusterId", r.namespace`;
  }

  // ─── Findings ────────────────────────────────────────────────

  async listFindings(
    scope: AccessScope,
    query: FindingListQuery,
  ): Promise<{ rows: FindingRow[]; total: number }> {
    const where = findingConditions(scope, query);
    const { field } = parseSort(query.sort);
    const order = orderBy(
      query.sort,
      {
        severity: Prisma.sql`f.severity`,
        vulnerabilityId: Prisma.sql`f."vulnerabilityId"`,
        packageName: Prisma.sql`f."packageName"`,
        namespace: Prisma.sql`f.namespace`,
        resourceName: Prisma.sql`r."resourceName"`,
        score: Prisma.sql`f.score`,
      },
      Prisma.sql`f.score DESC NULLS LAST, f.id`,
    );
    const sortJoin =
      field === 'resourceName'
        ? Prisma.sql`JOIN vulnerability_reports r ON r.id = f."reportId"`
        : Prisma.empty;
    // The page is chosen on findings alone; only its rows are joined to the other tables.
    // (A COUNT(*) OVER () in the page query is slower: it materializes every match.)
    const [page, count] = await Promise.all([
      this.prisma.$queryRaw<{ id: string }[]>`
        SELECT f.id::text AS id FROM findings f ${sortJoin}
        WHERE ${where}
        ${order}
        LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}`,
      this.prisma.$queryRaw<{ total: number }[]>`
        SELECT COUNT(*)::int AS total FROM findings f WHERE ${where}`,
    ]);
    const total = count[0]?.total ?? 0;
    const ids = page.map((row) => row.id);
    const rows =
      ids.length === 0
        ? []
        : await this.prisma.$queryRaw<FindingRow[]>`
            SELECT ${FINDING_COLUMNS}
            ${FINDINGS_FROM}
            JOIN clusters c ON c.id = f."clusterId"
            WHERE f.id = ANY(${ids}::bigint[])`;
    return { rows: inOrder(ids, rows, (row) => row.id), total };
  }

  async countFindings(scope: AccessScope, query: FindingExportQuery): Promise<number> {
    const [row] = await this.prisma.$queryRaw<{ total: number }[]>`
      SELECT COUNT(*)::int AS total FROM findings f WHERE ${findingConditions(scope, query)}`;
    return row?.total ?? 0;
  }

  /** Streams findings in id order, in batches (keyset pagination: no large offsets). */
  async *exportFindings(
    scope: AccessScope,
    query: FindingExportQuery,
    batchSize = 1_000,
  ): AsyncGenerator<FindingRow[]> {
    const where = findingConditions(scope, query);
    let after = 0n;
    for (;;) {
      const rows = await this.prisma.$queryRaw<FindingRow[]>`
        SELECT ${FINDING_COLUMNS}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = f."clusterId"
        WHERE ${where} AND f.id > ${after}
        ORDER BY f.id
        LIMIT ${batchSize}`;
      if (rows.length === 0) return;
      yield rows;
      after = BigInt(rows[rows.length - 1]?.id ?? '0');
      if (rows.length < batchSize) return;
    }
  }

  // ─── Vulnerabilities ─────────────────────────────────────────

  async listVulnerabilities(
    scope: AccessScope,
    query: VulnerabilityListQuery & { vulnerabilityId?: string },
  ): Promise<{ rows: VulnerabilityRow[]; total: number }> {
    const where = findingConditions(scope, query);
    const { field } = parseSort(query.sort);
    const order = orderBy(
      query.sort,
      {
        severity: Prisma.sql`MIN(f.severity)`,
        id: Prisma.sql`f."vulnerabilityId"`,
        occurrences: Prisma.sql`COUNT(*)`,
        clusters: Prisma.sql`COUNT(DISTINCT f."clusterId")`,
        images: Prisma.sql`COUNT(DISTINCT r."imageId")`,
        score: Prisma.sql`MAX(f.score)`,
      },
      Prisma.sql`COUNT(*) DESC, f."vulnerabilityId"`,
    );
    const sortJoin =
      field === 'images'
        ? Prisma.sql`JOIN vulnerability_reports r ON r.id = f."reportId"`
        : Prisma.empty;
    // Two steps: rank every vulnerability with cheap aggregates on findings alone, then
    // compute the expensive ones (distinct counts, package and version lists) for the page.
    const page = await this.prisma.$queryRaw<{ id: string; total: number }[]>`
      SELECT f."vulnerabilityId" AS id, (COUNT(*) OVER ())::int AS total
      FROM findings f ${sortJoin}
      WHERE ${where}
      GROUP BY f."vulnerabilityId"
      ${order}
      LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}`;
    let total = page[0]?.total;
    if (total === undefined) {
      // Past the last page (or nothing matches): count separately.
      const [row] = await this.prisma.$queryRaw<{ total: number }[]>`
        SELECT COUNT(*)::int AS total
        FROM (SELECT DISTINCT f."vulnerabilityId" FROM findings f WHERE ${where}) d`;
      total = row?.total ?? 0;
    }
    const ids = page.map((row) => row.id);
    if (ids.length === 0) return { rows: [], total };
    const rows = await this.prisma.$queryRaw<VulnerabilityRow[]>`
      SELECT f."vulnerabilityId" AS id, MAX(v.title) AS title, MIN(f.severity) AS severity,
             MAX(f.score) AS score, bool_or(f."hasFix") AS fixable, COUNT(*)::int AS occurrences,
             COUNT(DISTINCT f."clusterId")::int AS clusters,
             COUNT(DISTINCT (f."clusterId", f.namespace))::int AS namespaces,
             COUNT(DISTINCT r."imageId")::int AS images,
             (array_agg(DISTINCT f."packageName" ORDER BY f."packageName"))[1:5] AS packages,
             COUNT(DISTINCT f."packageName")::int AS "packageCount",
             COALESCE((array_agg(DISTINCT f."installedVersion" ORDER BY f."installedVersion")
               FILTER (WHERE f."installedVersion" <> ''))[1:5], '{}') AS "installedVersions",
             COALESCE((array_agg(DISTINCT f."fixedVersion" ORDER BY f."fixedVersion")
               FILTER (WHERE f."fixedVersion" IS NOT NULL))[1:5], '{}') AS "fixedVersions",
             MAX(v."primaryLink") AS "primaryLink", MAX(v."publishedAt") AS "publishedAt"
      FROM findings f
      JOIN vulnerability_reports r ON r.id = f."reportId"
      JOIN vulnerabilities v ON v.id = f."vulnerabilityId"
      WHERE ${where} AND f."vulnerabilityId" = ANY(${ids}::text[])
      GROUP BY f."vulnerabilityId"`;
    return { rows: inOrder(ids, rows, (row) => row.id), total };
  }

  /**
   * Counters for every vulnerability matching the filters: each one once, under its most
   * severe rating (MIN over the enum), as the list shows it.
   */
  async vulnerabilityListTotals(
    scope: AccessScope,
    filter: DashboardFilter,
  ): Promise<VulnerabilityListTotalsRow[]> {
    return this.prisma.$queryRaw<VulnerabilityListTotalsRow[]>`
      SELECT v.severity, COUNT(*)::int AS vulnerabilities,
             (COUNT(*) FILTER (WHERE v.fixable))::int AS fixable,
             COALESCE(SUM(v.occurrences), 0)::int AS occurrences
      FROM (
        SELECT MIN(f.severity) AS severity, bool_or(f."hasFix") AS fixable,
               COUNT(*) AS occurrences
        FROM findings f
        WHERE ${findingConditions(scope, filter)}
        GROUP BY f."vulnerabilityId"
      ) v
      GROUP BY v.severity`;
  }

  async vulnerabilityCatalog(id: string): Promise<VulnerabilityCatalogRow | null> {
    const [row] = await this.prisma.$queryRaw<VulnerabilityCatalogRow[]>`
      SELECT id, title, description, "primaryLink", "publishedAt", "lastModifiedAt"
      FROM vulnerabilities WHERE id = ${id}`;
    return row ?? null;
  }

  affectedBy(scope: AccessScope, vulnerabilityId: string): Promise<AffectedRow[]> {
    return this.prisma.$queryRaw<AffectedRow[]>`
      SELECT f."clusterId", c.name AS "clusterName", f.namespace, COUNT(*)::int AS occurrences,
             COUNT(DISTINCT r."imageId")::int AS images, bool_or(f."hasFix") AS fixable
      FROM findings f
      JOIN vulnerability_reports r ON r.id = f."reportId"
      JOIN clusters c ON c.id = f."clusterId"
      WHERE ${visible(scope, 'f')} AND f."vulnerabilityId" = ${vulnerabilityId}
      GROUP BY f."clusterId", c.name, f.namespace
      ORDER BY c.name, f.namespace`;
  }

  /** Package and version pairs affected by the vulnerability, in scope. */
  affectedPackages(
    scope: AccessScope,
    vulnerabilityId: string,
    limit = 200,
  ): Promise<AffectedPackageRow[]> {
    return this.prisma.$queryRaw<AffectedPackageRow[]>`
      SELECT f."packageName", ${ECOSYSTEM} AS "packageEcosystem", f."installedVersion",
             f."fixedVersion", COUNT(*)::int AS occurrences,
             COUNT(DISTINCT r."imageId")::int AS images,
             COUNT(DISTINCT f."clusterId")::int AS clusters
      FROM findings f
      JOIN vulnerability_reports r ON r.id = f."reportId"
      WHERE ${visible(scope, 'f')} AND f."vulnerabilityId" = ${vulnerabilityId}
      GROUP BY 1, 2, 3, 4
      ORDER BY f."packageName", f."installedVersion", f."fixedVersion" NULLS LAST
      LIMIT ${limit}`;
  }

  // ─── Images ──────────────────────────────────────────────────

  async listImages(
    scope: AccessScope,
    query: ImageListQuery & { imageId?: string },
  ): Promise<{ rows: ImageRow[]; total: number }> {
    const where = imageConditions(scope, query);
    const order = orderBy(
      query.sort,
      {
        // Lexicographic: most criticals first, then highs, and so on.
        severity: Prisma.sql`ROW(SUM(r."criticalCount"), SUM(r."highCount"), SUM(r."mediumCount"), SUM(r."lowCount"))`,
        reference: Prisma.sql`i.repository, i.tag`,
        occurrences: Prisma.sql`SUM(r."findingCount")`,
        workloads: Prisma.sql`COUNT(*)`,
      },
      Prisma.sql`i.repository, i.id`,
      [],
    );
    const [rows, count] = await Promise.all([
      this.prisma.$queryRaw<ImageRow[]>`
        SELECT i.id, i.registry, i.repository, i.tag, i.digest, COUNT(*)::int AS workloads,
               COUNT(DISTINCT r."clusterId")::int AS clusters, ${SEVERITY_SUMS},
               (array_agg(r."osFamily" ORDER BY r."reportUpdatedAt" DESC))[1] AS "osFamily",
               (array_agg(r."osName" ORDER BY r."reportUpdatedAt" DESC))[1] AS "osName",
               COALESCE(bool_or(r."osEosl"), false) AS "osEosl",
               (array_agg(r."scannerName" ORDER BY r."reportUpdatedAt" DESC))[1] AS "scannerName",
               (array_agg(r."scannerVersion" ORDER BY r."reportUpdatedAt" DESC))[1] AS "scannerVersion",
               MAX(r."reportUpdatedAt") AS "scannedAt"
        FROM vulnerability_reports r
        JOIN images i ON i.id = r."imageId"
        WHERE ${where}
        GROUP BY i.id
        ${order}
        LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}`,
      this.prisma.$queryRaw<{ total: number }[]>`
        SELECT COUNT(DISTINCT r."imageId")::int AS total
        FROM vulnerability_reports r JOIN images i ON i.id = r."imageId"
        WHERE ${where}`,
    ]);
    return { rows, total: count[0]?.total ?? 0 };
  }

  /**
   * Counters for every image matching the filters: images, workloads (current reports),
   * and the vulnerabilities in those reports. Unique CVEs are counted, never summed.
   */
  async imageListTotals(
    scope: AccessScope,
    filter: DashboardFilter,
  ): Promise<{ totals: ImageListTotalsRow | undefined; unique: number }> {
    const where = imageConditions(scope, filter);
    const [totals, unique] = await Promise.all([
      this.prisma.$queryRaw<ImageListTotalsRow[]>`
        SELECT COUNT(DISTINCT r."imageId")::int AS images, COUNT(*)::int AS workloads,
               ${SEVERITY_SUMS}
        FROM vulnerability_reports r JOIN images i ON i.id = r."imageId"
        WHERE ${where}`,
      this.prisma.$queryRaw<{ total: number }[]>`
        SELECT COUNT(*)::int AS total FROM (
          SELECT DISTINCT f."vulnerabilityId"
          FROM findings f
          WHERE ${visible(scope, 'f')} AND f."reportId" IN (
            SELECT r.id FROM vulnerability_reports r JOIN images i ON i.id = r."imageId"
            WHERE ${where})
        ) d`,
    ]);
    return { totals: totals[0], unique: unique[0]?.total ?? 0 };
  }

  async uniqueVulnerabilitiesByImage(
    scope: AccessScope,
    imageIds: readonly string[],
    filter: Pick<DashboardFilter, 'clusterId' | 'namespace'>,
  ): Promise<Map<string, number>> {
    if (imageIds.length === 0) return new Map();
    const rows = await this.prisma.$queryRaw<{ imageId: string; count: number }[]>`
      SELECT d."imageId", COUNT(*)::int AS count
      FROM (
        SELECT DISTINCT r."imageId", f."vulnerabilityId"
        FROM findings f JOIN vulnerability_reports r ON r.id = f."reportId"
        WHERE ${and([visible(scope, 'f'), ...locationConditions('f', filter)])}
          AND r."imageId" = ANY(${[...imageIds]}::uuid[])
      ) d
      GROUP BY d."imageId"`;
    return new Map(rows.map((row) => [row.imageId, row.count]));
  }

  // ─── Trends ──────────────────────────────────────────────────

  /** Changes when the collector applies new vulnerability settings to any cluster. */
  async appliedPolicyKey(): Promise<string> {
    const [row] = await this.prisma.$queryRaw<{ key: string | null }[]>`
      SELECT string_agg(COALESCE("policyFingerprint", '-'), ',' ORDER BY id) AS key FROM clusters`;
    return row?.key ?? '';
  }

  trendTotals(scope: AccessScope, query: TrendQuery, from: string): Promise<TrendRow[]> {
    return this.prisma.$queryRaw<TrendRow[]>`
      SELECT d.date::text AS date,
             SUM(d.occurrences)::int AS occurrences, SUM(d."fixableCount")::int AS fixable,
             SUM(d."criticalCount")::int AS critical, SUM(d."highCount")::int AS high,
             SUM(d."mediumCount")::int AS medium, SUM(d."lowCount")::int AS low,
             SUM(d."unknownCount")::int AS unknown
      FROM daily_namespace_stats d
      WHERE ${and([visible(scope, 'd'), ...locationConditions('d', query)])}
        AND d.date >= ${from}::date
      GROUP BY d.date
      ORDER BY d.date`;
  }

  /**
   * Unique vulnerabilities per day. Admins without filters read the fleet counts stored at
   * each sync (days without one, after a cluster deletion, are counted live); callers who
   * see a whole cluster read its stored counts; anything else is counted live in scope.
   */
  async trendUnique(
    scope: AccessScope,
    query: TrendQuery,
    from: string,
  ): Promise<Map<string, number>> {
    const wholeCluster =
      query.clusterId !== undefined &&
      (scope.kind === 'all' || scope.wholeClusterIds.includes(query.clusterId));
    if (query.namespace === undefined && scope.kind === 'all' && query.clusterId === undefined) {
      const rows = await this.prisma.$queryRaw<{ date: string; count: number }[]>`
        WITH missing AS (
          -- Days with data but no stored count (daily_namespace_stats is the small table
          -- written in the same transaction as the daily sets).
          SELECT DISTINCT n.date FROM daily_namespace_stats n
          WHERE n.date >= ${from}::date
            AND NOT EXISTS (SELECT 1 FROM daily_fleet_stats s WHERE s.date = n.date)
        )
        SELECT s.date::text AS date, s."uniqueVulnerabilities" AS count
        FROM daily_fleet_stats s WHERE s.date >= ${from}::date
        UNION ALL
        SELECT d.date::text, COUNT(*)::int
        FROM (SELECT DISTINCT dv.date, dv."vulnerabilityId" FROM daily_namespace_vulnerabilities dv
              WHERE dv.date IN (SELECT date FROM missing)) d
        GROUP BY d.date`;
      return new Map(rows.map((row) => [row.date, row.count]));
    }
    if (query.namespace === undefined && wholeCluster) {
      const rows = await this.prisma.$queryRaw<{ date: string; count: number }[]>`
        SELECT s.date::text AS date, s."uniqueVulnerabilities" AS count
        FROM daily_cluster_stats s
        WHERE s."clusterId" = ${query.clusterId}::uuid AND s.date >= ${from}::date`;
      return new Map(rows.map((row) => [row.date, row.count]));
    }
    const rows = await this.prisma.$queryRaw<{ date: string; count: number }[]>`
      SELECT d.date::text AS date, COUNT(*)::int AS count
      FROM (SELECT DISTINCT dv.date, dv."vulnerabilityId" FROM daily_namespace_vulnerabilities dv
            WHERE ${and([visible(scope, 'dv'), ...locationConditions('dv', query)])}
              AND dv.date >= ${from}::date) d
      GROUP BY d.date`;
    return new Map(rows.map((row) => [row.date, row.count]));
  }
}
