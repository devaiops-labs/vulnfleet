import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ALPHA, emptyTrend, filterOptionsBody, mockApi, overviewBody, readyBody } from './mock-api';
import { renderRoute } from './render';

const BRAVO = '00000000-0000-4000-8000-00000000000b';
const RESOURCE = '00000000-0000-4000-8000-0000000000c1';

const status = (enabled = true) => ({
  enabled,
  clusters: enabled
    ? [
        {
          id: ALPHA,
          name: 'alpha',
          displayName: 'Alpha production',
          status: 'AVAILABLE',
          error: null,
          syncedAt: '2026-12-10T19:00:00.000Z',
          reports: 4,
        },
        {
          id: BRAVO,
          name: 'bravo',
          displayName: 'Bravo staging',
          status: 'UNAVAILABLE',
          error: 'Listing configauditreports is forbidden: apply the current vulnfleet-reader RBAC',
          syncedAt: null,
          reports: 0,
        },
      ]
    : [],
});

const bySeverity = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };

const overview = {
  totals: {
    failedChecks: 4,
    checks: 4,
    resources: 1,
    scannedResources: 4,
    namespaces: 1,
    clusters: 1,
  },
  bySeverity,
  byKind: [{ kind: 'ReplicaSet', resources: 1, failedChecks: 4 }],
  topChecks: [
    {
      checkId: 'KSV017',
      title: 'Privileged container',
      category: 'Kubernetes Security Check',
      severity: 'HIGH',
      resources: 1,
    },
  ],
  topResources: [
    {
      id: RESOURCE,
      clusterId: ALPHA,
      clusterName: 'alpha',
      namespace: 'payments',
      kind: 'ReplicaSet',
      name: 'payments-api-7d9f8b6c5',
      failedChecks: 4,
      bySeverity,
    },
  ],
  topNamespaces: [
    { clusterId: ALPHA, clusterName: 'alpha', namespace: 'payments', failedChecks: 4, bySeverity },
  ],
};

const finding = (overrides: Record<string, unknown> = {}) => ({
  id: '1',
  severity: 'HIGH',
  checkId: 'KSV017',
  title: 'Privileged container',
  description: 'Privileged containers share namespaces with the host system.',
  category: 'Kubernetes Security Check',
  messages: "Container 'api' should set 'securityContext.privileged' to false",
  remediation: 'Change securityContext.privileged to false.',
  resourceId: RESOURCE,
  clusterId: ALPHA,
  clusterName: 'alpha',
  namespace: 'payments',
  scope: 'NAMESPACED',
  resourceKind: 'ReplicaSet',
  resourceName: 'payments-api-7d9f8b6c5',
  scannedAt: '2026-12-10T19:00:00.000Z',
  ...overrides,
});

const resource = {
  id: RESOURCE,
  clusterId: ALPHA,
  clusterName: 'alpha',
  namespace: 'payments',
  scope: 'NAMESPACED',
  resourceKind: 'ReplicaSet',
  resourceName: 'payments-api-7d9f8b6c5',
  failedChecks: 4,
  passedChecks: 1,
  bySeverity,
  scanner: 'Trivy 0.69.3',
  scannedAt: '2026-12-10T19:00:00.000Z',
};

const baseRoutes = (enabled = true) => ({
  '/health/ready': readyBody('up'),
  '/api/v1/overview': overviewBody,
  '/api/v1/trends': emptyTrend,
  '/api/v1/filter-options': filterOptionsBody,
  '/api/v1/images': { items: [], page: 1, pageSize: 5, total: 0 },
  '/api/v1/sbom/status': { enabled: false, clusters: [] },
  '/api/v1/secrets/status': { enabled: false, clusters: [] },
  '/api/v1/config-audit/status': status(enabled),
  '/api/v1/config-audit/overview': overview,
  '/api/v1/config-audit/filter-options': {
    categories: ['Kubernetes Security Check'],
    checks: [{ checkId: 'KSV017', title: 'Privileged container' }],
    kinds: ['ReplicaSet'],
    namespaces: [{ clusterId: ALPHA, namespace: 'payments' }],
  },
  '/api/v1/config-audit/findings': {
    items: [
      finding(),
      finding({
        id: '2',
        severity: 'LOW',
        checkId: 'KSV021',
        title: 'Runs with a low group ID',
        messages: "Container 'api' should set 'securityContext.runAsGroup' > 10000",
      }),
    ],
    page: 1,
    pageSize: 50,
    total: 2,
  },
  '/api/v1/config-audit/findings/totals': {
    failedChecks: 4,
    checks: 4,
    resources: 1,
    bySeverity,
  },
  '/api/v1/config-audit/resources': { items: [resource], page: 1, pageSize: 50, total: 1 },
});

describe('Config Audit area', () => {
  it('opens the overview from the Overview group and the other pages from their own group', async () => {
    mockApi(baseRoutes());
    const user = userEvent.setup();
    renderRoute('/');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    const overviews = within(nav).getByRole('list', { name: 'Overview' });
    await user.click(await within(overviews).findByRole('link', { name: 'Config Audit' }));
    expect(
      await screen.findByRole('heading', { name: 'Config audit overview' }),
    ).toBeInTheDocument();
    const group = within(nav).getByRole('button', { name: 'Config Audit' });
    expect(group).toHaveAttribute('aria-expanded', 'false');
    await user.click(group);
    const list = within(nav).getByRole('list', { name: 'Config Audit' });
    for (const name of ['Misconfigurations', 'Resources']) {
      expect(within(list).getByRole('link', { name })).toBeInTheDocument();
    }
  });

  it('hides the Config Audit group and overview when the feature is disabled', async () => {
    mockApi(baseRoutes(false));
    renderRoute('/');
    expect(await screen.findByTestId('exposure-value')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Config Audit' })).not.toBeInTheDocument();
    const overviews = screen.getByRole('list', { name: 'Overview' });
    expect(within(overviews).queryByRole('link', { name: 'Config Audit' })).not.toBeInTheDocument();
  });

  it('shows the overview with counters, every severity, links, and unavailable clusters', async () => {
    mockApi(baseRoutes());
    renderRoute('/config-audit');
    const totals = await screen.findByTestId('config-audit-totals');
    // 3 of 4 audited resources passed every check.
    expect(within(totals).getByText('75.0%')).toBeInTheDocument();
    expect(
      screen.getByRole('meter', { name: 'Audited resources without failed checks' }),
    ).toHaveAttribute('aria-valuenow', '3');
    // Low is shown even though the vulnerability settings count Critical and High only.
    expect(screen.getByRole('img', { name: /Low 1/ })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'ReplicaSet' })).toHaveAttribute(
      'href',
      '/config-audit/findings?kind=ReplicaSet',
    );
    expect(screen.getByRole('link', { name: 'Privileged container' })).toHaveAttribute(
      'href',
      '/config-audit/findings?checkId=KSV017',
    );
    expect(screen.getByRole('link', { name: 'payments-api-7d9f8b6c5' })).toHaveAttribute(
      'href',
      `/config-audit/findings?resourceId=${RESOURCE}`,
    );
    expect(await screen.findByText(/config audit unavailable/)).toBeInTheDocument();
  });

  it('exports the config audit of the selected namespace as PDF', async () => {
    mockApi(baseRoutes());
    renderRoute(`/config-audit?clusterId=${ALPHA}&namespace=payments`);
    const link = await screen.findByRole('link', { name: /Export PDF/ });
    expect(link).toHaveAttribute(
      'href',
      `/api/v1/config-audit/report.pdf?clusterId=${ALPHA}&namespace=payments`,
    );
  });

  it('keeps the PDF disabled until a cluster and a namespace are selected', async () => {
    mockApi(baseRoutes());
    renderRoute(`/config-audit?clusterId=${ALPHA}`);
    const link = await screen.findByRole('link', { name: /Export PDF/ });
    expect(link).toHaveAttribute('aria-disabled', 'true');
    expect(link).not.toHaveAttribute('href');
  });

  it('lists failed checks with counters for the filters and a CSV export', async () => {
    const calls = mockApi(baseRoutes());
    renderRoute(`/config-audit/findings?severity=HIGH,LOW&kind=ReplicaSet&clusterId=${ALPHA}`);
    expect(await screen.findByText('Privileged container')).toBeInTheDocument();
    expect(screen.getByText('Runs with a low group ID')).toBeInTheDocument();
    const totals = await screen.findByTestId('config-audit-totals');
    expect(within(totals).getByTestId('total-low')).toHaveTextContent('1');
    expect(screen.getByRole('link', { name: /Export CSV/ })).toHaveAttribute(
      'href',
      `/api/v1/config-audit/findings/export.csv?clusterId=${ALPHA}&severity=HIGH%2CLOW&kind=ReplicaSet`,
    );
    const request = calls.find((url) => url.pathname === '/api/v1/config-audit/findings');
    expect(request?.searchParams.get('severity')).toBe('HIGH,LOW');
    expect(request?.searchParams.get('kind')).toBe('ReplicaSet');
  });

  it('lists audited resources, linking to their failed checks', async () => {
    const calls = mockApi(baseRoutes());
    renderRoute('/config-audit/resources?failing=true');
    expect(await screen.findByRole('link', { name: 'payments-api-7d9f8b6c5' })).toHaveAttribute(
      'href',
      `/config-audit/findings?resourceId=${RESOURCE}`,
    );
    const request = calls.find((url) => url.pathname === '/api/v1/config-audit/resources');
    expect(request?.searchParams.get('failing')).toBe('true');
    const list = screen.getByRole('list', { name: 'Config Audit' });
    expect(within(list).getByRole('link', { name: 'Resources' })).toHaveAttribute(
      'aria-current',
      'page',
    );
  });
});
