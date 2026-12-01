/**
 * What a principal may see, resolved once per request by AccessScopeService and passed
 * to every repository method that reads reports. Repositories turn it into a SQL
 * condition with `scopeCondition()` (scope-sql.ts): the filter always runs in the
 * database, never after fetching data, and never only in the frontend.
 *
 * Rules (CLAUDE.md, Authorization):
 * - Deny by default: a restricted scope without grants sees nothing.
 * - A grant is a cluster plus a namespace; no namespace means the whole cluster.
 * - Cluster-scoped reports (namespace '') are visible only with a whole-cluster grant.
 */
export type AccessScope =
  | { readonly kind: 'all' }
  | {
      readonly kind: 'restricted';
      /** Clusters granted entirely, including their cluster-scoped reports. */
      readonly wholeClusterIds: readonly string[];
      /** Namespace grants in clusters that are not granted entirely. */
      readonly namespaces: readonly NamespaceGrant[];
    };

export interface NamespaceGrant {
  readonly clusterId: string;
  readonly namespace: string;
}

/** A grant as stored: `namespace = null` means the whole cluster. */
export interface Grant {
  readonly clusterId: string;
  readonly namespace: string | null;
}

export const ALL_SCOPE: AccessScope = { kind: 'all' };
export const EMPTY_SCOPE: AccessScope = { kind: 'restricted', wholeClusterIds: [], namespaces: [] };

/** Builds the effective scope: the union of the grants, normalized and de-duplicated. */
export function scopeFromGrants(grants: readonly Grant[]): AccessScope {
  const whole = new Set<string>();
  for (const grant of grants) if (grant.namespace === null) whole.add(grant.clusterId);
  const namespaces = new Map<string, NamespaceGrant>();
  for (const grant of grants) {
    // '' is not a namespace: cluster-scoped reports need a whole-cluster grant.
    if (grant.namespace === null || grant.namespace === '' || whole.has(grant.clusterId)) continue;
    namespaces.set(`${grant.clusterId}/${grant.namespace}`, {
      clusterId: grant.clusterId,
      namespace: grant.namespace,
    });
  }
  return {
    kind: 'restricted',
    wholeClusterIds: [...whole].sort(),
    namespaces: [...namespaces.values()].sort((a, b) =>
      a.clusterId === b.clusterId
        ? a.namespace.localeCompare(b.namespace)
        : a.clusterId.localeCompare(b.clusterId),
    ),
  };
}

/** Clusters the scope touches at all. `null` means every cluster. */
export function visibleClusterIds(scope: AccessScope): readonly string[] | null {
  if (scope.kind === 'all') return null;
  return [...new Set([...scope.wholeClusterIds, ...scope.namespaces.map((n) => n.clusterId)])];
}

/** In-memory check, for tests and single-row decisions; queries use scopeCondition(). */
export function scopeAllows(scope: AccessScope, clusterId: string, namespace: string): boolean {
  if (scope.kind === 'all') return true;
  if (scope.wholeClusterIds.includes(clusterId)) return true;
  return (
    namespace !== '' &&
    scope.namespaces.some((n) => n.clusterId === clusterId && n.namespace === namespace)
  );
}

/**
 * The part of a scope inside one cluster: the same grants, limited to that cluster. Never
 * widens the scope; a cluster outside it gives an empty scope.
 */
export function narrowToCluster(scope: AccessScope, clusterId: string): AccessScope {
  if (scope.kind === 'all')
    return { kind: 'restricted', wholeClusterIds: [clusterId], namespaces: [] };
  return {
    kind: 'restricted',
    wholeClusterIds: scope.wholeClusterIds.filter((id) => id === clusterId),
    namespaces: scope.namespaces.filter((n) => n.clusterId === clusterId),
  };
}
