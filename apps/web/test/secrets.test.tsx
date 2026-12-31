import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ALPHA, emptyTrend, filterOptionsBody, mockApi, overviewBody, readyBody } from './mock-api';
import { renderRoute } from './render';

const IMAGE = '00000000-0000-4000-8000-0000000000e2';
const BRAVO = '00000000-0000-4000-8000-00000000000b';
const REFERENCE = 'registry.example.com/acme/payments-api:1.4.2';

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
          error:
            'Listing exposedsecretreports is forbidden: apply the current vulnfleet-reader RBAC',
          syncedAt: null,
          reports: 0,
        },
      ]
    : [],
});

const bySeverity = { CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 1, UNKNOWN: 0 };

const secretOverview = {
  totals: {
    secrets: 4,
    rules: 3,
    images: 2,
    workloads: 2,
    scannedWorkloads: 8,
    namespaces: 1,
    clusters: 1,
  },
  bySeverity,
  byCategory: [
    { category: 'AWS', secrets: 2 },
    { category: 'GitHub', secrets: 2 },
  ],
  topRules: [
    {
      ruleId: 'aws-access-key-id',
      title: 'AWS Access Key ID',
      category: 'AWS',
      severity: 'CRITICAL',
      secrets: 2,
      images: 1,
    },
  ],
  topImages: [{ id: IMAGE, reference: REFERENCE, secrets: 3, workloads: 1, bySeverity }],
  topNamespaces: [
    { clusterId: ALPHA, clusterName: 'alpha', namespace: 'payments', secrets: 4, bySeverity },
  ],
};

const finding = (overrides: Record<string, unknown> = {}) => ({
  id: '1',
  severity: 'CRITICAL',
  ruleId: 'aws-access-key-id',
  title: 'AWS Access Key ID',
  category: 'AWS',
  target: '/app/config/settings.env',
  match: 'AWS_ACCESS_KEY_ID=********',
  clusterId: ALPHA,
  clusterName: 'alpha',
  namespace: 'payments',
  resourceKind: 'ReplicaSet',
  resourceName: 'payments-api-6d4b8',
  containerName: 'api',
  imageId: IMAGE,
  image: REFERENCE,
  digest: `sha256:${'2'.repeat(64)}`,
  scannedAt: '2026-12-10T19:00:00.000Z',
  ...overrides,
});

const secretImage = {
  id: IMAGE,
  reference: REFERENCE,
  registry: 'registry.example.com',
  repository: 'acme/payments-api',
  tag: '1.4.2',
  digest: `sha256:${'2'.repeat(64)}`,
  secrets: 3,
  bySeverity,
  rules: 2,
  workloads: 1,
  clusters: 1,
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
  '/api/v1/secrets/status': status(enabled),
  '/api/v1/secrets/overview': secretOverview,
  '/api/v1/secrets/filter-options': {
    categories: ['AWS', 'GitHub'],
    rules: [{ ruleId: 'aws-access-key-id', title: 'AWS Access Key ID' }],
  },
  '/api/v1/secrets/findings': {
    items: [
      finding(),
      finding({
        id: '2',
        severity: 'HIGH',
        ruleId: 'github-pat',
        title: 'GitHub Personal Access Token',
        category: 'GitHub',
        match: 'token: ghp_********',
      }),
    ],
    page: 1,
    pageSize: 50,
    total: 2,
  },
  '/api/v1/secrets/findings/totals': { secrets: 4, rules: 3, images: 2, workloads: 2, bySeverity },
  '/api/v1/secrets/images': { items: [secretImage], page: 1, pageSize: 50, total: 1 },
});

describe('Exposed Secrets area', () => {
  it('opens the overview from the Overview group and the other pages from their own group', async () => {
    mockApi(baseRoutes());
    const user = userEvent.setup();
    renderRoute('/');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    const overviews = within(nav).getByRole('list', { name: 'Overview' });
    await user.click(await within(overviews).findByRole('link', { name: 'Exposed Secrets' }));
    expect(
      await screen.findByRole('heading', { name: 'Exposed secrets overview' }),
    ).toBeInTheDocument();
    const group = within(nav).getByRole('button', { name: 'Exposed Secrets' });
    expect(group).toHaveAttribute('aria-expanded', 'false');
    await user.click(group);
    const list = within(nav).getByRole('list', { name: 'Exposed Secrets' });
    for (const name of ['Findings', 'Images']) {
      expect(within(list).getByRole('link', { name })).toBeInTheDocument();
    }
  });

  it('hides the Exposed Secrets group and overview when the feature is disabled', async () => {
    mockApi(baseRoutes(false));
    renderRoute('/');
    expect(await screen.findByTestId('exposure-value')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Exposed Secrets' })).not.toBeInTheDocument();
    const overviews = screen.getByRole('list', { name: 'Overview' });
    expect(
      within(overviews).queryByRole('link', { name: 'Exposed Secrets' }),
    ).not.toBeInTheDocument();
  });

  it('shows the overview with counters, every severity, links, and unavailable clusters', async () => {
    mockApi(baseRoutes());
    renderRoute('/secrets');
    const totals = await screen.findByTestId('secret-totals');
    expect(within(totals).getByText('4')).toBeInTheDocument();
    // 6 of 8 scanned workloads have no exposed secret.
    expect(within(totals).getByText('75.0%')).toBeInTheDocument();
    expect(
      screen.getByRole('meter', { name: 'Scanned workloads without exposed secrets' }),
    ).toHaveAttribute('aria-valuenow', '6');
    // Secrets show Low even though the vulnerability settings count Critical and High only.
    expect(screen.getByRole('img', { name: /Low 1/ })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'AWS' })).toHaveAttribute(
      'href',
      '/secrets/findings?category=AWS',
    );
    expect(screen.getByRole('link', { name: 'AWS Access Key ID' })).toHaveAttribute(
      'href',
      '/secrets/findings?ruleId=aws-access-key-id',
    );
    expect(screen.getByRole('link', { name: REFERENCE })).toHaveAttribute(
      'href',
      `/images/${IMAGE}?tab=secrets`,
    );
    expect(await screen.findByText(/exposed secrets unavailable/)).toBeInTheDocument();
  });

  it('exports the exposed secrets of the selected namespace as PDF', async () => {
    mockApi(baseRoutes());
    renderRoute(`/secrets?clusterId=${ALPHA}&namespace=payments`);
    const link = await screen.findByRole('link', { name: /Export PDF/ });
    expect(link).toHaveAttribute(
      'href',
      `/api/v1/secrets/report.pdf?clusterId=${ALPHA}&namespace=payments`,
    );
  });

  it('keeps the PDF disabled until a cluster and a namespace are selected', async () => {
    mockApi(baseRoutes());
    renderRoute(`/secrets?clusterId=${ALPHA}`);
    const link = await screen.findByRole('link', { name: /Export PDF/ });
    expect(link).toHaveAttribute('aria-disabled', 'true');
    expect(link).not.toHaveAttribute('href');
  });

  it('lists masked secrets with counters for the filters and a CSV export', async () => {
    const calls = mockApi(baseRoutes());
    renderRoute(`/secrets/findings?severity=CRITICAL,LOW&category=AWS&clusterId=${ALPHA}`);
    expect(await screen.findByText('AWS_ACCESS_KEY_ID=********')).toBeInTheDocument();
    expect(screen.getByText('token: ghp_********')).toBeInTheDocument();
    expect(screen.getAllByTitle('Secret value masked')).toHaveLength(2);
    const totals = await screen.findByTestId('secret-totals');
    expect(within(totals).getByTestId('total-low')).toHaveTextContent('1');
    expect(screen.getByRole('link', { name: /Export CSV/ })).toHaveAttribute(
      'href',
      `/api/v1/secrets/findings/export.csv?clusterId=${ALPHA}&severity=CRITICAL%2CLOW&category=AWS`,
    );
    const request = calls.find((url) => url.pathname === '/api/v1/secrets/findings');
    expect(request?.searchParams.get('severity')).toBe('CRITICAL,LOW');
    expect(request?.searchParams.get('category')).toBe('AWS');
    expect(screen.getByRole('button', { name: 'Low' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('lists images with exposed secrets, linking to their secrets tab', async () => {
    mockApi(baseRoutes());
    renderRoute('/secrets/images');
    expect(await screen.findByRole('link', { name: REFERENCE })).toHaveAttribute(
      'href',
      `/images/${IMAGE}?tab=secrets`,
    );
    const list = screen.getByRole('list', { name: 'Exposed Secrets' });
    expect(within(list).getByRole('link', { name: 'Images' })).toHaveAttribute(
      'aria-current',
      'page',
    );
  });
});

describe('image page, exposed secrets tab', () => {
  it('shows the masked secrets of the image and belongs to the Exposed Secrets group', async () => {
    mockApi({
      ...baseRoutes(),
      [`/api/v1/images/${IMAGE}`]: () => ({
        status: 404,
        body: { type: 'about:blank', title: 'Not Found', status: 404 },
      }),
      [`/api/v1/secrets/images/${IMAGE}`]: secretImage,
    });
    renderRoute(`/images/${IMAGE}?tab=secrets`);
    expect(await screen.findByRole('heading', { name: REFERENCE })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Exposed secrets' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(await screen.findByText('AWS_ACCESS_KEY_ID=********')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open in Findings' })).toHaveAttribute(
      'href',
      `/secrets/findings?imageId=${IMAGE}`,
    );
    const list = screen.getByRole('list', { name: 'Exposed Secrets' });
    expect(within(list).getByRole('link', { name: 'Images' })).toHaveAttribute(
      'aria-current',
      'page',
    );
  });
});
