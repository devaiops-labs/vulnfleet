import { vi } from 'vitest';

type Handler = (url: URL) => { status?: number; body: unknown };

export const adminMe = {
  id: '00000000-0000-4000-8000-0000000000ad',
  username: 'admin',
  displayName: 'Ada Admin',
  email: null,
  provider: 'local',
  isPlatformAdmin: true,
  mustChangePassword: false,
};

export const sessionConfig = { mode: 'session', localLogin: true, oidc: null };

export const unauthorized = () => ({
  status: 401,
  body: { type: 'about:blank', title: 'Unauthorized', status: 401 },
});

/**
 * Routes fetch() by path prefix; unmatched paths answer 404. Returns the call log.
 * A signed-in platform admin is the default; override "/api/v1/auth/me" to change it.
 */
export function mockApi(overrides: Record<string, unknown>) {
  const routes: Record<string, unknown> = {
    '/api/v1/auth/me': adminMe,
    '/api/v1/auth/config': sessionConfig,
    ...overrides,
  };
  const calls: URL[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, 'http://localhost');
    calls.push(url);
    const key = Object.keys(routes)
      .filter(
        (prefix) =>
          url.pathname === prefix ||
          url.pathname.startsWith(`${prefix}/`) ||
          url.pathname.startsWith(prefix),
      )
      .sort((a, b) => b.length - a.length)[0];
    const route = key === undefined ? undefined : routes[key];
    const result =
      route === undefined
        ? { status: 404, body: { type: 'about:blank', title: 'Not Found', status: 404 } }
        : typeof route === 'function'
          ? (route as Handler)(url)
          : { body: route };
    return Promise.resolve(
      new Response(JSON.stringify(result.body), {
        status: result.status ?? 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
  });
  return calls;
}

export const readyBody = (status: 'up' | 'down') => ({
  status,
  checks: {
    database:
      status === 'up' ? { status, durationMs: 2 } : { status, durationMs: 2, error: 'timeout' },
  },
  version: '1.2.3',
  timestamp: '2026-11-28T20:00:00.000Z',
});

const ALPHA = '00000000-0000-4000-8000-00000000000a';
export const counts = (c: number, h: number, m: number, l: number, u = 0) => ({
  CRITICAL: c,
  HIGH: h,
  MEDIUM: m,
  LOW: l,
  UNKNOWN: u,
});

export const overviewBody = {
  totals: {
    occurrences: 12,
    uniqueVulnerabilities: 9,
    fixable: 7,
    bySeverity: counts(3, 4, 3, 1, 1),
  },
  reports: 6,
  images: 5,
  topNamespaces: [
    {
      clusterId: ALPHA,
      clusterName: 'alpha',
      namespace: 'payments',
      occurrences: 6,
      bySeverity: counts(2, 1, 2, 1),
    },
  ],
  clusters: [
    {
      id: ALPHA,
      name: 'alpha',
      displayName: 'Alpha production',
      lastSuccessfulSyncAt: null,
      lastSyncStatus: 'FAILED',
      stale: true,
      reports: 6,
      namespaces: 4,
      totals: {
        occurrences: 12,
        uniqueVulnerabilities: 9,
        fixable: 7,
        bySeverity: counts(3, 4, 3, 1, 1),
      },
    },
  ],
};

export const emptyTrend = { from: '2026-10-30', to: '2026-11-28', points: [] };
export const filterOptionsBody = {
  clusters: [{ id: ALPHA, name: 'alpha', displayName: 'Alpha production' }],
  namespaces: [
    { clusterId: ALPHA, namespace: '' },
    { clusterId: ALPHA, namespace: 'payments' },
  ],
};
export { ALPHA };
