import { expect, test, type Page } from '@playwright/test';
import { mockDashboardApi } from './dashboard-mocks.js';

/** Exposed Secrets area (docs/adr/0023) on the production web build, with the API mocked. */
const IMAGE = '00000000-0000-4000-8000-0000000000e2';
const CLUSTER = '00000000-0000-4000-8000-0000000000c1';
const reference = 'registry.example.com/acme/payments-api:1.4.2';
const digest = `sha256:${'2'.repeat(64)}`;
const bySeverity = { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 1, UNKNOWN: 0 };

const secretImage = {
  id: IMAGE,
  reference,
  registry: 'registry.example.com',
  repository: 'acme/payments-api',
  tag: '1.4.2',
  digest,
  secrets: 3,
  bySeverity,
  rules: 3,
  workloads: 1,
  clusters: 1,
  scanner: 'Trivy 0.69.3',
  scannedAt: '2026-12-10T19:00:00.000Z',
};

const secret = {
  id: '1',
  severity: 'CRITICAL',
  ruleId: 'aws-access-key-id',
  title: 'AWS Access Key ID',
  category: 'AWS',
  target: '/app/config/settings.env',
  match: 'AWS_ACCESS_KEY_ID=********************',
  clusterId: CLUSTER,
  clusterName: 'alpha',
  namespace: 'payments',
  resourceKind: 'ReplicaSet',
  resourceName: 'payments-api-7d9f8b6c5',
  containerName: 'api',
  imageId: IMAGE,
  image: reference,
  digest,
  scannedAt: '2026-12-10T19:00:00.000Z',
};

const SECRETS: Record<string, unknown> = {
  '/api/v1/secrets/status': {
    enabled: true,
    clusters: [
      {
        id: CLUSTER,
        name: 'alpha',
        displayName: 'alpha',
        status: 'AVAILABLE',
        error: null,
        syncedAt: '2026-12-10T19:00:00.000Z',
        reports: 2,
      },
    ],
  },
  '/api/v1/secrets/overview': {
    totals: {
      secrets: 3,
      rules: 3,
      images: 1,
      workloads: 1,
      scannedWorkloads: 2,
      namespaces: 1,
      clusters: 1,
    },
    bySeverity,
    byCategory: [
      { category: 'AWS', secrets: 1 },
      { category: 'GitHub', secrets: 1 },
      { category: 'Generic', secrets: 1 },
    ],
    topRules: [
      {
        ruleId: 'aws-access-key-id',
        title: 'AWS Access Key ID',
        category: 'AWS',
        severity: 'CRITICAL',
        secrets: 1,
        images: 1,
      },
    ],
    topImages: [{ id: IMAGE, reference, secrets: 3, workloads: 1, bySeverity }],
    topNamespaces: [
      { clusterId: CLUSTER, clusterName: 'alpha', namespace: 'payments', secrets: 3, bySeverity },
    ],
  },
  '/api/v1/secrets/filter-options': {
    categories: ['AWS', 'Generic', 'GitHub'],
    rules: [{ ruleId: 'aws-access-key-id', title: 'AWS Access Key ID' }],
  },
  '/api/v1/secrets/findings': { items: [secret], page: 1, pageSize: 50, total: 1 },
  '/api/v1/secrets/findings/totals': { secrets: 3, rules: 3, images: 1, workloads: 1, bySeverity },
  '/api/v1/secrets/images': { items: [secretImage], page: 1, pageSize: 50, total: 1 },
  [`/api/v1/secrets/images/${IMAGE}`]: secretImage,
};

async function mockSecretsApi(page: Page): Promise<void> {
  await mockDashboardApi(page);
  // Registered last, so it answers the exposed secrets paths first.
  await page.route('**/api/v1/secrets/**', async (route) => {
    const url = new URL(route.request().url());
    const body = SECRETS[url.pathname];
    await route.fulfill({
      status: body ? 200 : 404,
      contentType: 'application/json',
      body: JSON.stringify(body ?? { type: 'about:blank', title: 'Not Found', status: 404 }),
    });
  });
}

test.describe('Exposed Secrets area (web build, API mocked)', () => {
  test('opens the overview from the Overview group, then findings and images', async ({ page }) => {
    const errors: string[] = [];
    page.on('console', (message) => {
      if (message.type() === 'error') errors.push(message.text());
    });
    await mockSecretsApi(page);
    await page.goto('/');
    const nav = page.getByRole('navigation', { name: 'Main' });
    await nav
      .getByRole('list', { name: 'Overview' })
      .getByRole('link', { name: 'Exposed Secrets' })
      .click();
    await expect(page).toHaveURL(/\/secrets$/);
    await expect(page.getByRole('heading', { name: 'Exposed secrets overview' })).toBeVisible();
    await nav.getByRole('button', { name: 'Exposed Secrets' }).click();
    const group = nav.getByRole('list', { name: 'Exposed Secrets' });
    await group.getByRole('link', { name: 'Findings' }).click();
    // Values are masked; the table says so.
    await expect(page.getByText('AWS_ACCESS_KEY_ID=********************')).toBeVisible();
    await expect(page.getByTestId('secret-totals')).toContainText('Exposed secrets');
    await group.getByRole('link', { name: 'Images' }).click();
    await expect(page.getByRole('link', { name: reference })).toHaveAttribute(
      'href',
      `/images/${IMAGE}?tab=secrets`,
    );
    expect(errors).toEqual([]);
  });

  test('shows the overview counters and charts, and exports a namespace report as PDF', async ({
    page,
  }) => {
    await mockSecretsApi(page);
    await page.goto('/secrets');
    await expect(page.getByTestId('secret-totals')).toContainText('Workloads without secrets');
    await expect(page.getByRole('list', { name: 'Exposed secrets by category' })).toBeVisible();
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    await page.screenshot({ path: 'test-results/secrets-overview.png', fullPage: true });
    await page.goto(`/secrets?clusterId=${CLUSTER}&namespace=payments`);
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'href',
      `/api/v1/secrets/report.pdf?clusterId=${CLUSTER}&namespace=payments`,
    );
  });

  test('opens the exposed secrets tab of an image from a deep link', async ({ page }) => {
    await mockSecretsApi(page);
    await page.goto(`/images/${IMAGE}?tab=secrets`);
    await expect(page.getByRole('tab', { name: 'Exposed secrets' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await expect(page.getByText('AWS_ACCESS_KEY_ID=********************')).toBeVisible();
    await page.getByRole('tab', { name: 'Vulnerabilities' }).click();
    await expect(page).toHaveURL(new RegExp(`/images/${IMAGE}$`));
  });
});
