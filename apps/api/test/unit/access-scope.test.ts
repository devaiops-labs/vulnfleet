import { describe, expect, it } from 'vitest';
import {
  ALL_SCOPE,
  EMPTY_SCOPE,
  narrowToCluster,
  scopeAllows,
  scopeFromGrants,
  visibleClusterIds,
} from '../../src/access/access-scope.js';
import { scopeCondition } from '../../src/access/scope-sql.js';
import { parseDevGrants } from '../../src/auth/auth.guard.js';

const A = '00000000-0000-4000-8000-00000000000a';
const B = '00000000-0000-4000-8000-00000000000b';

describe('AccessScope', () => {
  it('denies everything without grants', () => {
    const scope = scopeFromGrants([]);
    expect(scopeAllows(scope, A, 'payments')).toBe(false);
    expect(scopeAllows(scope, A, '')).toBe(false);
    expect(visibleClusterIds(scope)).toEqual([]);
    expect(scopeCondition(scope, 'f').sql).toBe('FALSE');
  });

  it('allows everything for the all scope', () => {
    expect(scopeAllows(ALL_SCOPE, A, '')).toBe(true);
    expect(visibleClusterIds(ALL_SCOPE)).toBeNull();
    expect(scopeCondition(ALL_SCOPE, 'f').sql).toBe('TRUE');
  });

  it('shows cluster-scoped reports only with a whole-cluster grant', () => {
    const scope = scopeFromGrants([
      { clusterId: A, namespace: null },
      { clusterId: B, namespace: 'payments' },
    ]);
    expect(scopeAllows(scope, A, '')).toBe(true);
    expect(scopeAllows(scope, A, 'anything')).toBe(true);
    expect(scopeAllows(scope, B, 'payments')).toBe(true);
    expect(scopeAllows(scope, B, '')).toBe(false);
    expect(scopeAllows(scope, B, 'shop')).toBe(false);
    expect([...(visibleClusterIds(scope) ?? [])].sort()).toEqual([A, B]);
  });

  it('normalizes grants: whole cluster absorbs namespaces, "" is not a namespace', () => {
    const scope = scopeFromGrants([
      { clusterId: A, namespace: 'payments' },
      { clusterId: A, namespace: null },
      { clusterId: B, namespace: 'shop' },
      { clusterId: B, namespace: 'shop' },
      { clusterId: B, namespace: '' },
    ]);
    expect(scope).toEqual({
      kind: 'restricted',
      wholeClusterIds: [A],
      namespaces: [{ clusterId: B, namespace: 'shop' }],
    });
  });

  it('builds parameterized SQL and refuses unsafe aliases', () => {
    const condition = scopeCondition(scopeFromGrants([{ clusterId: B, namespace: 'shop' }]), 'r');
    expect(condition.sql).toContain('r."clusterId"');
    expect(condition.sql).not.toContain('shop');
    expect(condition.values).toEqual([[B], ['shop']]);
    expect(() => scopeCondition(ALL_SCOPE, 'f; DROP TABLE x')).toThrow(/Invalid SQL alias/);
  });
});

describe('development grants header', () => {
  it('parses whole-cluster and namespace grants', () => {
    expect(parseDevGrants(`${A}, ${B}/payments`)).toEqual([
      { clusterId: A, namespace: null },
      { clusterId: B, namespace: 'payments' },
    ]);
    expect(parseDevGrants('none')).toEqual([]);
  });

  it('falls back to no grants on any invalid entry', () => {
    expect(parseDevGrants(`${A},not-a-uuid`)).toEqual([]);
    expect(parseDevGrants(`${A}/Bad_Namespace`)).toEqual([]);
    expect(parseDevGrants('')).toEqual([]);
  });
});

describe('narrowToCluster', () => {
  const A = '00000000-0000-4000-8000-00000000000a';
  const B = '00000000-0000-4000-8000-00000000000b';

  it('limits the whole fleet to one cluster', () => {
    expect(narrowToCluster(ALL_SCOPE, A)).toEqual({
      kind: 'restricted',
      wholeClusterIds: [A],
      namespaces: [],
    });
  });

  it('keeps only the grants inside the cluster and never widens them', () => {
    const scope = scopeFromGrants([
      { clusterId: A, namespace: 'payments' },
      { clusterId: B, namespace: null },
    ]);
    expect(narrowToCluster(scope, A)).toEqual({
      kind: 'restricted',
      wholeClusterIds: [],
      namespaces: [{ clusterId: A, namespace: 'payments' }],
    });
    expect(narrowToCluster(scope, B)).toEqual({
      kind: 'restricted',
      wholeClusterIds: [B],
      namespaces: [],
    });
    expect(narrowToCluster(EMPTY_SCOPE, A)).toEqual(EMPTY_SCOPE);
  });
});
