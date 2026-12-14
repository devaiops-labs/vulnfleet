import { Inject, Injectable } from '@nestjs/common';
import {
  parseSort,
  type SecretFilter,
  type SecretImageListQuery,
  type SecretLocationQuery,
  type Severity,
} from '@vulnfleet/shared';
import type { AccessScope } from '../access/access-scope.js';
import { clusterScopeCondition, scopeCondition } from '../access/scope-sql.js';
import { containsPattern } from '../dashboard/dashboard.repository.js';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

/**
 * Read-only queries of the Exposed Secrets area (docs/adr/0023). Every query starts from the
 * exposed secret reports the caller may see: in scope (AccessScope, on the denormalized
 * cluster and namespace), current (not superseded), and not in an excluded namespace.
 * Every severity is shown: the counted severities and suppressions of the vulnerability
 * settings do not apply to secrets.
 */

export interface SeverityCountsRow {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}

export interface SecretFindingRow {
  id: string;
  severity: Severity;
  ruleId: string;
  title: string;
  category: string;
  target: string;
  match: string;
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
  reportUpdatedAt: Date;
}

export interface SecretImageRow extends SeverityCountsRow {
  id: string;
  registry: string;
  repository: string;
  tag: string;
  digest: string;
  secrets: number;
  rules: number;
  workloads: number;
  clusters: number;
  scanner: string | null;
  scannedAt: Date;
}

export interface SecretClusterRow {
  id: string;
  name: string;
  displayName: string;
  secretStatus: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED' | null;
  secretError: string | null;
  secretSyncedAt: Date | null;
  reports: number;
}

export interface SecretWorkloadRow {
  imageId: string;
  resourceKind: string;
  resourceName: string;
  containerName: string;
  secrets: number;
}

const and = (conditions: Prisma.Sql[]) =>
  conditions.length === 0 ? Prisma.sql`TRUE` : Prisma.join(conditions, ' AND ');

/** Severity counts of the rows of `alias` (a secret_findings alias). */
const SEVERITY_COUNTS = (alias: string) => {
  const t = Prisma.raw(alias);
  return Prisma.sql`
    COUNT(*) FILTER (WHERE ${t}.severity = 'CRITICAL')::int AS critical,
    COUNT(*) FILTER (WHERE ${t}.severity = 'HIGH')::int AS high,
    COUNT(*) FILTER (WHERE ${t}.severity = 'MEDIUM')::int AS medium,
    COUNT(*) FILTER (WHERE ${t}.severity = 'LOW')::int AS low,
    COUNT(*) FILTER (WHERE ${t}.severity = 'UNKNOWN')::int AS unknown`;
};

/** The reports the caller sees, with the cluster and namespace filters. */
function visibleReports(scope: AccessScope, filter: SecretLocationQuery): Prisma.Sql {
  const conditions: Prisma.Sql[] = [
    scopeCondition(scope, 'xr'),
    Prisma.sql`NOT xr.superseded AND NOT xr.excluded`,
  ];
  if (filter.clusterId) conditions.push(Prisma.sql`xr."clusterId" = ${filter.clusterId}::uuid`);
  if (filter.namespace !== undefined)
    conditions.push(Prisma.sql`xr.namespace = ${filter.namespace}`);
  return and(conditions);
}

/**
 * Secrets the caller sees that match the filters. Expects the aliases xf (secret_findings),
 * xr (secret_reports), and i (images).
 */
function findingConditions(scope: AccessScope, filter: SecretFilter): Prisma.Sql {
  const conditions: Prisma.Sql[] = [visibleReports(scope, filter), scopeCondition(scope, 'xf')];
  if (filter.severity && filter.severity.length > 0) {
    conditions.push(Prisma.sql`xf.severity = ANY(${filter.severity}::"Severity"[])`);
  }
  if (filter.category) conditions.push(Prisma.sql`xf.category = ${filter.category}`);
  if (filter.ruleId) conditions.push(Prisma.sql`xf."ruleId" = ${filter.ruleId}`);
  if (filter.imageId) conditions.push(Prisma.sql`xr."imageId" = ${filter.imageId}::uuid`);
  if (filter.q) {
    const pattern = containsPattern(filter.q);
    conditions.push(Prisma.sql`(xf."ruleId" ILIKE ${pattern} OR xf.title ILIKE ${pattern}
      OR xf.category ILIKE ${pattern} OR xf.target ILIKE ${pattern}
      OR xr."resourceName" ILIKE ${pattern} OR i.repository ILIKE ${pattern}
      OR i.registry ILIKE ${pattern} OR i.tag ILIKE ${pattern})`);
  }
  return and(conditions);
}

const FINDINGS_FROM = Prisma.sql`
  FROM secret_findings xf
  JOIN secret_reports xr ON xr.id = xf."reportId"
  JOIN images i ON i.id = xr."imageId"`;

const FINDING_COLUMNS = Prisma.sql`
  xf.id::text AS id, xf.severity, xf."ruleId", xf.title, xf.category, xf.target, xf.match,
  xf."clusterId", c.name AS "clusterName", xf.namespace, xr."resourceKind", xr."resourceName",
  xr."containerName", xr."imageId", i.registry, i.repository, i.tag, i.digest,
  xr."reportUpdatedAt"`;

const FINDING_SORT: Record<string, Prisma.Sql> = {
  severity: Prisma.sql`xf.severity`,
  ruleId: Prisma.sql`xf."ruleId"`,
  category: Prisma.sql`xf.category`,
  target: Prisma.sql`xf.target`,
  namespace: Prisma.sql`xf.namespace`,
  resourceName: Prisma.sql`xr."resourceName"`,
  image: Prisma.sql`i.repository`,
};

const IMAGE_SORT: Record<string, Prisma.Sql> = {
  severity: Prisma.sql`ROW(SUM(r."criticalCount"), SUM(r."highCount"), SUM(r."mediumCount"), SUM(r."lowCount"))`,
  reference: Prisma.sql`i.repository`,
  secrets: Prisma.sql`SUM(r."secretCount")`,
  workloads: Prisma.sql`COUNT(*)`,
  scannedAt: Prisma.sql`MAX(r."reportUpdatedAt")`,
};

/**
 * ORDER BY for "field" / "-field". The Severity enum sorts CRITICAL first, so "-severity"
 * of a single severity is ascending; `inverted` lists such fields.
 */
function orderBy(
  sort: string,
  columns: Record<string, Prisma.Sql>,
  tie: Prisma.Sql,
  inverted: readonly string[] = [],
): Prisma.Sql {
  const { field, direction } = parseSort(sort);
  const column = columns[field];
  if (!column) throw new Error(`Unsupported sort field: ${field}`);
  const descending = inverted.includes(field) ? direction === 'asc' : direction === 'desc';
  return Prisma.sql`ORDER BY ${column} ${Prisma.raw(descending ? 'DESC' : 'ASC')} NULLS LAST, ${tie}`;
}

@Injectable()
export class SecretsRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  clusters(scope: AccessScope): Promise<SecretClusterRow[]> {
    return this.prisma.$queryRaw<SecretClusterRow[]>`
      SELECT c.id, c.name, c."displayName", c."secretStatus"::text AS "secretStatus",
             c."secretError", c."secretSyncedAt",
             (SELECT COUNT(*)::int FROM secret_reports xr
              WHERE xr."clusterId" = c.id AND ${scopeCondition(scope, 'xr')}
                AND NOT xr.superseded AND NOT xr.excluded) AS reports
      FROM clusters c
      WHERE ${clusterScopeCondition(scope, 'c')}
      ORDER BY c.name`;
  }

  async overview(scope: AccessScope, filter: SecretLocationQuery) {
    const where = findingConditions(scope, filter);
    const [totals, reports, byCategory, topRules, topImages, topNamespaces] = await Promise.all([
      this.prisma.$queryRaw<
        (SeverityCountsRow & {
          secrets: number;
          rules: number;
          images: number;
          workloads: number;
          namespaces: number;
          clusters: number;
        })[]
      >`
        WITH v AS (
          SELECT xf.severity, xf."ruleId", xr.id AS "reportId", xr."imageId", xf."clusterId",
                 xf.namespace
          ${FINDINGS_FROM}
          WHERE ${where}
        )
        SELECT COUNT(*)::int AS secrets, ${SEVERITY_COUNTS('v')},
               (SELECT COUNT(*) FROM (SELECT DISTINCT "ruleId" FROM v) d)::int AS rules,
               (SELECT COUNT(*) FROM (SELECT DISTINCT "imageId" FROM v) d)::int AS images,
               (SELECT COUNT(*) FROM (SELECT DISTINCT "reportId" FROM v) d)::int AS workloads,
               (SELECT COUNT(*) FROM (SELECT DISTINCT "clusterId", namespace FROM v) d)::int
                 AS namespaces,
               (SELECT COUNT(*) FROM (SELECT DISTINCT "clusterId" FROM v) d)::int AS clusters
        FROM v`,
      this.prisma.$queryRaw<{ reports: number }[]>`
        SELECT COUNT(*)::int AS reports FROM secret_reports xr
        WHERE ${visibleReports(scope, filter)}`,
      this.prisma.$queryRaw<{ category: string; secrets: number }[]>`
        SELECT xf.category, COUNT(*)::int AS secrets
        ${FINDINGS_FROM}
        WHERE ${where}
        GROUP BY xf.category ORDER BY secrets DESC, xf.category LIMIT 10`,
      this.prisma.$queryRaw<
        {
          ruleId: string;
          title: string;
          category: string;
          severity: Severity;
          secrets: number;
          images: number;
        }[]
      >`
        SELECT xf."ruleId", MAX(xf.title) AS title, MAX(xf.category) AS category,
               MIN(xf.severity) AS severity, COUNT(*)::int AS secrets,
               COUNT(DISTINCT xr."imageId")::int AS images
        ${FINDINGS_FROM}
        WHERE ${where}
        GROUP BY xf."ruleId"
        ORDER BY MIN(xf.severity), secrets DESC, xf."ruleId" LIMIT 10`,
      this.prisma.$queryRaw<
        (SeverityCountsRow & {
          id: string;
          registry: string;
          repository: string;
          tag: string;
          digest: string;
          secrets: number;
          workloads: number;
        })[]
      >`
        SELECT i.id, i.registry, i.repository, i.tag, i.digest, COUNT(*)::int AS secrets,
               ${SEVERITY_COUNTS('xf')}, COUNT(DISTINCT xr.id)::int AS workloads
        ${FINDINGS_FROM}
        WHERE ${where}
        GROUP BY i.id
        ORDER BY secrets DESC, i.repository, i.id LIMIT 5`,
      this.prisma.$queryRaw<
        (SeverityCountsRow & {
          clusterId: string;
          clusterName: string;
          namespace: string;
          secrets: number;
        })[]
      >`
        SELECT xf."clusterId", c.name AS "clusterName", xf.namespace, COUNT(*)::int AS secrets,
               ${SEVERITY_COUNTS('xf')}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = xf."clusterId"
        WHERE ${where}
        GROUP BY xf."clusterId", c.name, xf.namespace
        ORDER BY critical DESC, high DESC, medium DESC, low DESC, secrets DESC, c.name,
                 xf.namespace
        LIMIT 10`,
    ]);
    return {
      totals: totals[0],
      scannedWorkloads: reports[0]?.reports ?? 0,
      byCategory,
      topRules,
      topImages,
      topNamespaces,
    };
  }

  async listFindings(
    scope: AccessScope,
    filter: SecretFilter & { page: number; pageSize: number; sort: string },
  ): Promise<{ rows: SecretFindingRow[]; total: number }> {
    const where = findingConditions(scope, filter);
    const order = orderBy(filter.sort, FINDING_SORT, Prisma.sql`xf.id`, ['severity']);
    const [rows, count] = await Promise.all([
      this.prisma.$queryRaw<SecretFindingRow[]>`
        SELECT ${FINDING_COLUMNS}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = xf."clusterId"
        WHERE ${where}
        ${order}
        LIMIT ${filter.pageSize} OFFSET ${(filter.page - 1) * filter.pageSize}`,
      this.prisma.$queryRaw<{ total: number }[]>`
        SELECT COUNT(*)::int AS total ${FINDINGS_FROM} WHERE ${where}`,
    ]);
    return { rows, total: count[0]?.total ?? 0 };
  }

  async totals(scope: AccessScope, filter: SecretFilter) {
    const [row] = await this.prisma.$queryRaw<
      (SeverityCountsRow & { secrets: number; rules: number; images: number; workloads: number })[]
    >`
      WITH v AS (
        SELECT xf.severity, xf."ruleId", xr.id AS "reportId", xr."imageId"
        ${FINDINGS_FROM}
        WHERE ${findingConditions(scope, filter)}
      )
      SELECT COUNT(*)::int AS secrets, ${SEVERITY_COUNTS('v')},
             (SELECT COUNT(*) FROM (SELECT DISTINCT "ruleId" FROM v) d)::int AS rules,
             (SELECT COUNT(*) FROM (SELECT DISTINCT "imageId" FROM v) d)::int AS images,
             (SELECT COUNT(*) FROM (SELECT DISTINCT "reportId" FROM v) d)::int AS workloads
      FROM v`;
    return row;
  }

  async countFindings(scope: AccessScope, filter: SecretFilter): Promise<number> {
    const [row] = await this.prisma.$queryRaw<{ total: number }[]>`
      SELECT COUNT(*)::int AS total ${FINDINGS_FROM} WHERE ${findingConditions(scope, filter)}`;
    return row?.total ?? 0;
  }

  /** Streams the secrets that match, in the order of `sort`, in batches (keyset on id). */
  async *exportFindings(
    scope: AccessScope,
    filter: SecretFilter & { sort: string },
    batchSize = 1_000,
  ): AsyncGenerator<SecretFindingRow[]> {
    const where = findingConditions(scope, filter);
    let after = 0n;
    for (;;) {
      const rows = await this.prisma.$queryRaw<SecretFindingRow[]>`
        SELECT ${FINDING_COLUMNS}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = xf."clusterId"
        WHERE ${where} AND xf.id > ${after}
        ORDER BY xf.id
        LIMIT ${batchSize}`;
      if (rows.length === 0) return;
      yield rows;
      after = BigInt(rows[rows.length - 1]?.id ?? '0');
      if (rows.length < batchSize) return;
    }
  }

  /** Categories and rules of the secrets the caller sees, for the filters. */
  async filterOptions(scope: AccessScope, filter: SecretLocationQuery) {
    const where = findingConditions(scope, filter);
    const [categories, rules] = await Promise.all([
      this.prisma.$queryRaw<{ category: string }[]>`
        SELECT DISTINCT xf.category ${FINDINGS_FROM} WHERE ${where} ORDER BY xf.category`,
      this.prisma.$queryRaw<{ ruleId: string; title: string }[]>`
        SELECT xf."ruleId", MAX(xf.title) AS title ${FINDINGS_FROM} WHERE ${where}
        GROUP BY xf."ruleId" ORDER BY xf."ruleId" LIMIT 500`,
    ]);
    return { categories: categories.map((row) => row.category), rules };
  }

  /**
   * Images of the reports the caller sees, with their secrets. `exposedOnly` leaves out
   * images whose reports found nothing (the list); the image page asks for one image either
   * way, to tell "scanned, nothing found" from "not scanned".
   */
  async listImages(
    scope: AccessScope,
    query: SecretImageListQuery & { imageId?: string; exposedOnly?: boolean },
  ): Promise<{ rows: SecretImageRow[]; total: number }> {
    const conditions = [visibleReports(scope, query)];
    if (query.imageId) conditions.push(Prisma.sql`xr."imageId" = ${query.imageId}::uuid`);
    if (query.q) {
      const pattern = containsPattern(query.q);
      conditions.push(Prisma.sql`(xr."resourceName" ILIKE ${pattern} OR xr."imageId" IN (
        SELECT qi.id FROM images qi WHERE qi.repository ILIKE ${pattern}
          OR qi.registry ILIKE ${pattern} OR qi.tag ILIKE ${pattern} OR qi.digest ILIKE ${pattern}))`);
    }
    const having =
      query.exposedOnly === false ? Prisma.empty : Prisma.sql`HAVING SUM(r."secretCount") > 0`;
    const reports = Prisma.sql`SELECT xr.* FROM secret_reports xr WHERE ${and(conditions)}`;
    const order = orderBy(query.sort, IMAGE_SORT, Prisma.sql`i.repository, i.tag, i.id`);
    const [rows, count] = await Promise.all([
      this.prisma.$queryRaw<SecretImageRow[]>`
        WITH r AS (${reports})
        SELECT i.id, i.registry, i.repository, i.tag, i.digest,
               SUM(r."secretCount")::int AS secrets,
               SUM(r."criticalCount")::int AS critical, SUM(r."highCount")::int AS high,
               SUM(r."mediumCount")::int AS medium, SUM(r."lowCount")::int AS low,
               SUM(r."unknownCount")::int AS unknown,
               (SELECT COUNT(*) FROM (
                  SELECT DISTINCT xf."ruleId" FROM secret_findings xf
                  WHERE xf."reportId" = ANY(array_agg(r.id))) d)::int AS rules,
               COUNT(*)::int AS workloads, COUNT(DISTINCT r."clusterId")::int AS clusters,
               (array_agg(NULLIF(trim(r."scannerName" || ' ' || r."scannerVersion"), '')
                          ORDER BY r."reportUpdatedAt" DESC))[1] AS scanner,
               MAX(r."reportUpdatedAt") AS "scannedAt"
        FROM r JOIN images i ON i.id = r."imageId"
        GROUP BY i.id
        ${having}
        ${order}
        LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}`,
      this.prisma.$queryRaw<{ total: number }[]>`
        WITH r AS (${reports})
        SELECT COUNT(*)::int AS total FROM (
          SELECT r."imageId" FROM r GROUP BY r."imageId" ${having}) x`,
    ]);
    return { rows, total: count[0]?.total ?? 0 };
  }

  /** The workloads (current, visible reports) of a namespace, with their secrets, for the PDF. */
  workloads(scope: AccessScope, filter: SecretLocationQuery): Promise<SecretWorkloadRow[]> {
    return this.prisma.$queryRaw<SecretWorkloadRow[]>`
      SELECT xr."imageId", xr."resourceKind", xr."resourceName", xr."containerName",
             xr."secretCount" AS secrets
      FROM secret_reports xr
      WHERE ${visibleReports(scope, filter)}
      ORDER BY xr."resourceKind", xr."resourceName", xr."containerName"`;
  }
}
