import { Inject, Injectable } from '@nestjs/common';
import {
  parseSort,
  type ConfigAuditFilter,
  type ConfigAuditLocationQuery,
  type ConfigAuditResourceListQuery,
  type Severity,
} from '@vulnfleet/shared';
import type { AccessScope } from '../access/access-scope.js';
import { clusterScopeCondition, scopeCondition } from '../access/scope-sql.js';
import { containsPattern } from '../dashboard/dashboard.repository.js';
import { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

/**
 * Read-only queries of the Config Audit area (docs/adr/0024). Every query starts from the
 * config audit reports the caller may see: in scope (AccessScope, on the denormalized
 * cluster and namespace; cluster-scoped reports need a whole-cluster grant), current (not
 * superseded), and not in an excluded namespace. Every severity is shown.
 */

export interface SeverityCountsRow {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}

export interface ConfigAuditFindingRow {
  id: string;
  severity: Severity;
  checkId: string;
  title: string;
  description: string;
  category: string;
  messages: string;
  remediation: string;
  resourceId: string;
  clusterId: string;
  clusterName: string;
  namespace: string;
  scope: 'NAMESPACED' | 'CLUSTER';
  resourceKind: string;
  resourceName: string;
  reportUpdatedAt: Date;
}

export interface ConfigAuditResourceRow extends SeverityCountsRow {
  id: string;
  clusterId: string;
  clusterName: string;
  namespace: string;
  scope: 'NAMESPACED' | 'CLUSTER';
  resourceKind: string;
  resourceName: string;
  failedChecks: number;
  passedChecks: number;
  scanner: string | null;
  scannedAt: Date;
}

export interface ConfigAuditClusterRow {
  id: string;
  name: string;
  displayName: string;
  configAuditStatus: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED' | null;
  configAuditError: string | null;
  configAuditSyncedAt: Date | null;
  reports: number;
}

const and = (conditions: Prisma.Sql[]) =>
  conditions.length === 0 ? Prisma.sql`TRUE` : Prisma.join(conditions, ' AND ');

/** Severity counts of the rows of `alias` (a config_audit_findings alias). */
const SEVERITY_COUNTS = (alias: string) => {
  const t = Prisma.raw(alias);
  return Prisma.sql`
    COUNT(*) FILTER (WHERE ${t}.severity = 'CRITICAL')::int AS critical,
    COUNT(*) FILTER (WHERE ${t}.severity = 'HIGH')::int AS high,
    COUNT(*) FILTER (WHERE ${t}.severity = 'MEDIUM')::int AS medium,
    COUNT(*) FILTER (WHERE ${t}.severity = 'LOW')::int AS low,
    COUNT(*) FILTER (WHERE ${t}.severity = 'UNKNOWN')::int AS unknown`;
};

/** The reports the caller sees, with the cluster, namespace, and kind filters. */
function visibleReports(
  scope: AccessScope,
  filter: ConfigAuditLocationQuery & { kind?: string | undefined; resourceId?: string | undefined },
): Prisma.Sql {
  const conditions: Prisma.Sql[] = [
    scopeCondition(scope, 'ar'),
    Prisma.sql`NOT ar.superseded AND NOT ar.excluded`,
  ];
  if (filter.clusterId) conditions.push(Prisma.sql`ar."clusterId" = ${filter.clusterId}::uuid`);
  if (filter.namespace !== undefined)
    conditions.push(Prisma.sql`ar.namespace = ${filter.namespace}`);
  if (filter.kind) conditions.push(Prisma.sql`ar."resourceKind" = ${filter.kind}`);
  if (filter.resourceId) conditions.push(Prisma.sql`ar.id = ${filter.resourceId}::uuid`);
  return and(conditions);
}

/**
 * Failed checks the caller sees that match the filters. Expects the aliases af
 * (config_audit_findings) and ar (config_audit_reports).
 */
function findingConditions(scope: AccessScope, filter: ConfigAuditFilter): Prisma.Sql {
  const conditions: Prisma.Sql[] = [visibleReports(scope, filter), scopeCondition(scope, 'af')];
  if (filter.severity && filter.severity.length > 0) {
    conditions.push(Prisma.sql`af.severity = ANY(${filter.severity}::"Severity"[])`);
  }
  if (filter.category) conditions.push(Prisma.sql`af.category = ${filter.category}`);
  if (filter.checkId) conditions.push(Prisma.sql`af."checkId" = ${filter.checkId}`);
  if (filter.q) {
    const pattern = containsPattern(filter.q);
    conditions.push(Prisma.sql`(af."checkId" ILIKE ${pattern} OR af.title ILIKE ${pattern}
      OR af.messages ILIKE ${pattern} OR ar."resourceName" ILIKE ${pattern}
      OR ar."resourceKind" ILIKE ${pattern})`);
  }
  return and(conditions);
}

const FINDINGS_FROM = Prisma.sql`
  FROM config_audit_findings af
  JOIN config_audit_reports ar ON ar.id = af."reportId"`;

const FINDING_COLUMNS = Prisma.sql`
  af.id::text AS id, af.severity, af."checkId", af.title, af.description, af.category,
  af.messages, af.remediation, ar.id AS "resourceId", af."clusterId", c.name AS "clusterName",
  af.namespace, ar.scope::text AS scope, ar."resourceKind", ar."resourceName",
  ar."reportUpdatedAt"`;

const FINDING_SORT: Record<string, Prisma.Sql> = {
  severity: Prisma.sql`af.severity`,
  checkId: Prisma.sql`af."checkId"`,
  category: Prisma.sql`af.category`,
  namespace: Prisma.sql`af.namespace`,
  resourceKind: Prisma.sql`ar."resourceKind"`,
  resourceName: Prisma.sql`ar."resourceName"`,
};

const RESOURCE_SORT: Record<string, Prisma.Sql> = {
  severity: Prisma.sql`ROW(ar."criticalCount", ar."highCount", ar."mediumCount", ar."lowCount")`,
  resourceName: Prisma.sql`ar."resourceName"`,
  resourceKind: Prisma.sql`ar."resourceKind"`,
  namespace: Prisma.sql`ar.namespace`,
  failedChecks: Prisma.sql`ar."failedCount"`,
  scannedAt: Prisma.sql`ar."reportUpdatedAt"`,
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
export class ConfigAuditRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  clusters(scope: AccessScope): Promise<ConfigAuditClusterRow[]> {
    return this.prisma.$queryRaw<ConfigAuditClusterRow[]>`
      SELECT c.id, c.name, c."displayName", c."configAuditStatus"::text AS "configAuditStatus",
             c."configAuditError", c."configAuditSyncedAt",
             (SELECT COUNT(*)::int FROM config_audit_reports ar
              WHERE ar."clusterId" = c.id AND ${scopeCondition(scope, 'ar')}
                AND NOT ar.superseded AND NOT ar.excluded) AS reports
      FROM clusters c
      WHERE ${clusterScopeCondition(scope, 'c')}
      ORDER BY c.name`;
  }

  async overview(scope: AccessScope, filter: ConfigAuditLocationQuery) {
    const where = findingConditions(scope, filter);
    const [totals, reports, byKind, topChecks, topResources, topNamespaces] = await Promise.all([
      this.prisma.$queryRaw<
        (SeverityCountsRow & {
          failedChecks: number;
          checks: number;
          resources: number;
          namespaces: number;
          clusters: number;
        })[]
      >`
        WITH v AS (
          SELECT af.severity, af."checkId", ar.id AS "reportId", af."clusterId", af.namespace
          ${FINDINGS_FROM}
          WHERE ${where}
        )
        SELECT COUNT(*)::int AS "failedChecks", ${SEVERITY_COUNTS('v')},
               (SELECT COUNT(*) FROM (SELECT DISTINCT "checkId" FROM v) d)::int AS checks,
               (SELECT COUNT(*) FROM (SELECT DISTINCT "reportId" FROM v) d)::int AS resources,
               (SELECT COUNT(*) FROM (SELECT DISTINCT "clusterId", namespace FROM v
                                      WHERE namespace <> '') d)::int AS namespaces,
               (SELECT COUNT(*) FROM (SELECT DISTINCT "clusterId" FROM v) d)::int AS clusters
        FROM v`,
      this.prisma.$queryRaw<{ reports: number }[]>`
        SELECT COUNT(*)::int AS reports FROM config_audit_reports ar
        WHERE ${visibleReports(scope, filter)}`,
      this.prisma.$queryRaw<{ kind: string; resources: number; failedChecks: number }[]>`
        SELECT ar."resourceKind" AS kind, COUNT(DISTINCT ar.id)::int AS resources,
               COUNT(*)::int AS "failedChecks"
        ${FINDINGS_FROM}
        WHERE ${where}
        GROUP BY ar."resourceKind" ORDER BY "failedChecks" DESC, ar."resourceKind" LIMIT 10`,
      this.prisma.$queryRaw<
        {
          checkId: string;
          title: string;
          category: string;
          severity: Severity;
          resources: number;
        }[]
      >`
        SELECT af."checkId", MAX(af.title) AS title, MAX(af.category) AS category,
               MIN(af.severity) AS severity, COUNT(DISTINCT ar.id)::int AS resources
        ${FINDINGS_FROM}
        WHERE ${where}
        GROUP BY af."checkId"
        ORDER BY MIN(af.severity), resources DESC, af."checkId" LIMIT 10`,
      this.prisma.$queryRaw<
        (SeverityCountsRow & {
          id: string;
          clusterId: string;
          clusterName: string;
          namespace: string;
          kind: string;
          name: string;
          failedChecks: number;
        })[]
      >`
        SELECT ar.id, ar."clusterId", c.name AS "clusterName", ar.namespace,
               ar."resourceKind" AS kind, ar."resourceName" AS name,
               COUNT(*)::int AS "failedChecks", ${SEVERITY_COUNTS('af')}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = ar."clusterId"
        WHERE ${where}
        GROUP BY ar.id, c.name
        ORDER BY critical DESC, high DESC, medium DESC, "failedChecks" DESC, ar."resourceName",
                 ar.id
        LIMIT 5`,
      this.prisma.$queryRaw<
        (SeverityCountsRow & {
          clusterId: string;
          clusterName: string;
          namespace: string;
          failedChecks: number;
        })[]
      >`
        SELECT af."clusterId", c.name AS "clusterName", af.namespace,
               COUNT(*)::int AS "failedChecks", ${SEVERITY_COUNTS('af')}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = af."clusterId"
        WHERE ${where} AND af.namespace <> ''
        GROUP BY af."clusterId", c.name, af.namespace
        ORDER BY critical DESC, high DESC, medium DESC, low DESC, "failedChecks" DESC, c.name,
                 af.namespace
        LIMIT 10`,
    ]);
    return {
      totals: totals[0],
      scannedResources: reports[0]?.reports ?? 0,
      byKind,
      topChecks,
      topResources,
      topNamespaces,
    };
  }

  async listFindings(
    scope: AccessScope,
    filter: ConfigAuditFilter & { page: number; pageSize: number; sort: string },
  ): Promise<{ rows: ConfigAuditFindingRow[]; total: number }> {
    const where = findingConditions(scope, filter);
    const order = orderBy(filter.sort, FINDING_SORT, Prisma.sql`af.id`, ['severity']);
    const [rows, count] = await Promise.all([
      this.prisma.$queryRaw<ConfigAuditFindingRow[]>`
        SELECT ${FINDING_COLUMNS}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = af."clusterId"
        WHERE ${where}
        ${order}
        LIMIT ${filter.pageSize} OFFSET ${(filter.page - 1) * filter.pageSize}`,
      this.prisma.$queryRaw<{ total: number }[]>`
        SELECT COUNT(*)::int AS total ${FINDINGS_FROM} WHERE ${where}`,
    ]);
    return { rows, total: count[0]?.total ?? 0 };
  }

  async totals(scope: AccessScope, filter: ConfigAuditFilter) {
    const [row] = await this.prisma.$queryRaw<
      (SeverityCountsRow & { failedChecks: number; checks: number; resources: number })[]
    >`
      WITH v AS (
        SELECT af.severity, af."checkId", ar.id AS "reportId"
        ${FINDINGS_FROM}
        WHERE ${findingConditions(scope, filter)}
      )
      SELECT COUNT(*)::int AS "failedChecks", ${SEVERITY_COUNTS('v')},
             (SELECT COUNT(*) FROM (SELECT DISTINCT "checkId" FROM v) d)::int AS checks,
             (SELECT COUNT(*) FROM (SELECT DISTINCT "reportId" FROM v) d)::int AS resources
      FROM v`;
    return row;
  }

  async countFindings(scope: AccessScope, filter: ConfigAuditFilter): Promise<number> {
    const [row] = await this.prisma.$queryRaw<{ total: number }[]>`
      SELECT COUNT(*)::int AS total ${FINDINGS_FROM} WHERE ${findingConditions(scope, filter)}`;
    return row?.total ?? 0;
  }

  /** Streams the failed checks that match, in batches (keyset on id). */
  async *exportFindings(
    scope: AccessScope,
    filter: ConfigAuditFilter,
    batchSize = 1_000,
  ): AsyncGenerator<ConfigAuditFindingRow[]> {
    const where = findingConditions(scope, filter);
    let after = 0n;
    for (;;) {
      const rows = await this.prisma.$queryRaw<ConfigAuditFindingRow[]>`
        SELECT ${FINDING_COLUMNS}
        ${FINDINGS_FROM}
        JOIN clusters c ON c.id = af."clusterId"
        WHERE ${where} AND af.id > ${after}
        ORDER BY af.id
        LIMIT ${batchSize}`;
      if (rows.length === 0) return;
      yield rows;
      after = BigInt(rows[rows.length - 1]?.id ?? '0');
      if (rows.length < batchSize) return;
    }
  }

  /** Categories, checks, and resource kinds of the failed checks the caller sees. */
  async filterOptions(scope: AccessScope, filter: ConfigAuditLocationQuery) {
    const where = findingConditions(scope, filter);
    const [categories, checks, kinds, namespaces] = await Promise.all([
      this.prisma.$queryRaw<{ category: string }[]>`
        SELECT DISTINCT af.category ${FINDINGS_FROM} WHERE ${where} ORDER BY af.category`,
      this.prisma.$queryRaw<{ checkId: string; title: string }[]>`
        SELECT af."checkId", MAX(af.title) AS title ${FINDINGS_FROM} WHERE ${where}
        GROUP BY af."checkId" ORDER BY af."checkId" LIMIT 500`,
      this.prisma.$queryRaw<{ kind: string }[]>`
        SELECT DISTINCT ar."resourceKind" AS kind FROM config_audit_reports ar
        WHERE ${visibleReports(scope, filter)} ORDER BY kind LIMIT 200`,
      this.prisma.$queryRaw<{ clusterId: string; namespace: string }[]>`
        SELECT DISTINCT ar."clusterId", ar.namespace FROM config_audit_reports ar
        WHERE ${visibleReports(scope, { clusterId: filter.clusterId })}
        ORDER BY ar.namespace, ar."clusterId" LIMIT 2000`,
    ]);
    return {
      categories: categories.map((row) => row.category),
      checks,
      kinds: kinds.map((row) => row.kind),
      namespaces,
    };
  }

  /** The audited resources the caller sees (one current report each). */
  async listResources(
    scope: AccessScope,
    query: ConfigAuditResourceListQuery & { resourceId?: string | undefined },
  ): Promise<{ rows: ConfigAuditResourceRow[]; total: number }> {
    const conditions = [visibleReports(scope, query)];
    if (query.failing === true) conditions.push(Prisma.sql`ar."failedCount" > 0`);
    if (query.failing === false) conditions.push(Prisma.sql`ar."failedCount" = 0`);
    if (query.q) {
      const pattern = containsPattern(query.q);
      conditions.push(Prisma.sql`(ar."resourceName" ILIKE ${pattern}
        OR ar."resourceKind" ILIKE ${pattern} OR ar.namespace ILIKE ${pattern})`);
    }
    const where = and(conditions);
    const order = orderBy(query.sort, RESOURCE_SORT, Prisma.sql`ar."resourceName", ar.id`);
    const [rows, count] = await Promise.all([
      this.prisma.$queryRaw<ConfigAuditResourceRow[]>`
        SELECT ar.id, ar."clusterId", c.name AS "clusterName", ar.namespace,
               ar.scope::text AS scope, ar."resourceKind", ar."resourceName",
               ar."failedCount" AS "failedChecks", ar."passedCount" AS "passedChecks",
               ar."criticalCount" AS critical, ar."highCount" AS high,
               ar."mediumCount" AS medium, ar."lowCount" AS low, ar."unknownCount" AS unknown,
               NULLIF(trim(ar."scannerName" || ' ' || ar."scannerVersion"), '') AS scanner,
               ar."reportUpdatedAt" AS "scannedAt"
        FROM config_audit_reports ar
        JOIN clusters c ON c.id = ar."clusterId"
        WHERE ${where}
        ${order}
        LIMIT ${query.pageSize} OFFSET ${(query.page - 1) * query.pageSize}`,
      this.prisma.$queryRaw<{ total: number }[]>`
        SELECT COUNT(*)::int AS total FROM config_audit_reports ar WHERE ${where}`,
    ]);
    return { rows, total: count[0]?.total ?? 0 };
  }
}
