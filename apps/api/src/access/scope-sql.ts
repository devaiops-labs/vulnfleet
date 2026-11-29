import { Prisma } from '../generated/prisma/client.js';
import { visibleClusterIds, type AccessScope } from './access-scope.js';

/**
 * The single place where an AccessScope becomes SQL. Every query that reads reports,
 * findings, or snapshots must AND this condition, using the alias of a table that has
 * "clusterId" and namespace columns (vulnerability_reports, findings,
 * daily_namespace_stats, daily_namespace_vulnerabilities).
 *
 * Allowed to import Prisma (eslint exception) because it only builds SQL fragments.
 */
const ALIAS = /^[a-z][a-z0-9_]{0,30}$/;

function alias(name: string): Prisma.Sql {
  if (!ALIAS.test(name)) throw new Error(`Invalid SQL alias: ${name}`);
  return Prisma.raw(name);
}

export function scopeCondition(scope: AccessScope, tableAlias: string): Prisma.Sql {
  const t = alias(tableAlias);
  if (scope.kind === 'all') return Prisma.sql`TRUE`;
  const parts: Prisma.Sql[] = [];
  if (scope.wholeClusterIds.length > 0) {
    parts.push(Prisma.sql`${t}."clusterId" = ANY(${[...scope.wholeClusterIds]}::uuid[])`);
  }
  if (scope.namespaces.length > 0) {
    parts.push(Prisma.sql`(${t}.namespace <> '' AND (${t}."clusterId", ${t}.namespace) IN (
      SELECT * FROM unnest(${scope.namespaces.map((n) => n.clusterId)}::uuid[],
                           ${scope.namespaces.map((n) => n.namespace)}::text[])))`);
  }
  return parts.length === 0 ? Prisma.sql`FALSE` : Prisma.sql`(${Prisma.join(parts, ' OR ')})`;
}

/** Condition on the clusters table: clusters the scope touches. */
export function clusterScopeCondition(scope: AccessScope, tableAlias: string): Prisma.Sql {
  const t = alias(tableAlias);
  const ids = visibleClusterIds(scope);
  if (ids === null) return Prisma.sql`TRUE`;
  if (ids.length === 0) return Prisma.sql`FALSE`;
  return Prisma.sql`${t}.id = ANY(${ids}::uuid[])`;
}
