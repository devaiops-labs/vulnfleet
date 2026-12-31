import { expect, test, type Page } from '@playwright/test';
import { mockDashboardApi } from './dashboard-mocks.js';

/** Config Audit area (docs/adr/0024) on the production web build, with the API mocked. */
const CLUSTER = '00000000-0000-4000-8000-0000000000c1';
const RESOURCE = '00000000-0000-4000-8000-0000000000d1';
const bySeverity = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };

const resource = {
  id: RESOURCE,
  clusterId: CLUSTER,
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

const finding = {
  id: '1',
  severity: 'HIGH',
  checkId: 'KSV017',
  title: 'Privileged container',
  description: 'Privileged containers share namespaces with the host system.',
  category: 'Kubernetes Security Check',
  messages: "Container 'api' should set 'securityContext.privileged' to false",
  remediation: 'Change securityContext.privileged to false.',
  resourceId: RESOURCE,
  clusterId: CLUSTER,
  clusterName: 'alpha',
  namespace: 'payments',
  scope: 'NAMESPACED',
  resourceKind: 'ReplicaSet',
  resourceName: 'payments-api-7d9f8b6c5',
  scannedAt: '2026-12-10T19:00:00.000Z',
};

const CONFIG_AUDIT: Record<string, unknown> = {
  '/api/v1/config-audit/status': {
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
  '/api/v1/config-audit/overview': {
    totals: {
      failedChecks: 4,
      checks: 4,
      resources: 1,
      scannedResources: 2,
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
        clusterId: CLUSTER,
        clusterName: 'alpha',
        namespace: 'payments',
        kind: 'ReplicaSet',
        name: 'payments-api-7d9f8b6c5',
        failedChecks: 4,
        bySeverity,
      },
    ],
    topNamespaces: [
      {
        clusterId: CLUSTER,
        clusterName: 'alpha',
        namespace: 'payments',
        failedChecks: 4,
        bySeverity,
      },
    ],
  },
  '/api/v1/config-audit/filter-options': {
    categories: ['Kubernetes Security Check'],
    checks: [{ checkId: 'KSV017', title: 'Privileged container' }],
    kinds: ['ReplicaSet'],
    namespaces: [{ clusterId: CLUSTER, namespace: 'payments' }],
  },
  '/api/v1/config-audit/findings': { items: [finding], page: 1, pageSize: 50, total: 1 },
  '/api/v1/config-audit/findings/totals': { failedChecks: 4, checks: 4, resources: 1, bySeverity },
  '/api/v1/config-audit/resources': { items: [resource], page: 1, pageSize: 50, total: 1 },
  [`/api/v1/config-audit/resources/${RESOURCE}`]: resource,
};

async function mockConfigAuditApi(page: Page): Promise<void> {
  await mockDashboardApi(page);
  // Registered last, so it answers the config audit paths first.
  await page.route('**/api/v1/config-audit/**', async (route) => {
    const url = new URL(route.request().url());
    const body = CONFIG_AUDIT[url.pathname];
    await route.fulfill({
      status: body ? 200 : 404,
      contentType: 'application/json',
      body: JSON.stringify(body ?? { type: 'about:blank', title: 'Not Found', status: 404 }),
    });
  });
}

test.describe('Config Audit area (web build, API mocked)', () => {
  test('opens the overview from the Overview group, then misconfigurations and resources', async ({
    page,
  }) => {
    const errors: string[] = [];
    page.on('console', (message) => {
      if (message.type() === 'error') errors.push(message.text());
    });
    await mockConfigAuditApi(page);
    await page.goto('/');
    const nav = page.getByRole('navigation', { name: 'Main' });
    await nav
      .getByRole('list', { name: 'Overview' })
      .getByRole('link', { name: 'Config Audit' })
      .click();
    await expect(page).toHaveURL(/\/config-audit$/);
    await expect(page.getByRole('heading', { name: 'Config audit overview' })).toBeVisible();
    await nav.getByRole('button', { name: 'Config Audit' }).click();
    const group = nav.getByRole('list', { name: 'Config Audit' });
    await group.getByRole('link', { name: 'Misconfigurations' }).click();
    await expect(page.getByText('Privileged container', { exact: true })).toBeVisible();
    await expect(page.getByTestId('config-audit-totals')).toContainText('Failed checks');
    await group.getByRole('link', { name: 'Resources' }).click();
    await expect(page.getByRole('link', { name: 'payments-api-7d9f8b6c5' })).toHaveAttribute(
      'href',
      `/config-audit/findings?resourceId=${RESOURCE}`,
    );
    expect(errors).toEqual([]);
  });

  test('shows the overview counters and charts, and exports a namespace report as PDF', async ({
    page,
  }) => {
    await mockConfigAuditApi(page);
    await page.goto('/config-audit');
    await expect(page.getByTestId('config-audit-totals')).toContainText('Resources passing');
    await expect(page.getByRole('list', { name: 'Failed checks by resource kind' })).toBeVisible();
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    await page.screenshot({ path: 'test-results/config-audit-overview.png', fullPage: true });
    await page.goto(`/config-audit?clusterId=${CLUSTER}&namespace=payments`);
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'href',
      `/api/v1/config-audit/report.pdf?clusterId=${CLUSTER}&namespace=payments`,
    );
  });
});
