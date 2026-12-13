import { expect, test, type Page } from '@playwright/test';
import { ALPHA, mockDashboardApi } from './dashboard-mocks.js';

/** SBOM area (docs/adr/0021) on the production web build, with the API mocked. */
const IMAGE = '00000000-0000-4000-8000-0000000000e1';
const CLUSTER = '00000000-0000-4000-8000-0000000000c1';
const reference = 'registry.example.com/acme/payments-api:1.4.2';
const digest = `sha256:${'1'.repeat(64)}`;

const sbomImage = {
  id: IMAGE,
  reference,
  registry: 'registry.example.com',
  repository: 'acme/payments-api',
  tag: '1.4.2',
  digest,
  os: 'alpine 3.20.1',
  components: 7,
  dependencies: 2,
  licenses: 4,
  workloads: 2,
  clusters: 1,
  specVersion: '1.5',
  scanner: 'Trivy 0.69.3',
  bomBytes: 312_000,
  scannedAt: new Date().toISOString(),
};

const component = {
  id: '1',
  name: 'libexample',
  group: null,
  version: '1.0.0',
  type: 'library',
  ecosystem: 'apk',
  purl: 'pkg:apk/alpine/libexample@1.0.0',
  licenses: ['MIT'],
  imageId: IMAGE,
  image: reference,
  digest,
  workloads: 2,
  clusters: 1,
  vulnerabilities: 1,
};

const SBOM: Record<string, unknown> = {
  '/api/v1/sbom/status': {
    enabled: true,
    clusters: [
      {
        id: ALPHA,
        name: 'alpha',
        displayName: 'Alpha production',
        status: 'AVAILABLE',
        error: null,
        syncedAt: new Date().toISOString(),
        reports: 2,
      },
    ],
  },
  '/api/v1/sbom/overview': {
    totals: {
      images: 1,
      workloads: 2,
      clusters: 1,
      components: 7,
      uniqueComponents: 7,
      licenses: 4,
    },
    byType: [
      { type: 'library', components: 5 },
      { type: 'operating-system', components: 1 },
      { type: 'application', components: 1 },
    ],
    byLicense: [{ license: 'MIT', components: 2 }],
    withoutLicense: 1,
    byEcosystem: [{ ecosystem: 'apk', components: 6 }],
    topComponents: [
      { name: 'libexample', group: null, ecosystems: ['apk'], images: 1, versions: 1 },
    ],
    largestImages: [{ id: IMAGE, reference, components: 7, workloads: 2 }],
  },
  '/api/v1/sbom/components': { items: [component], page: 1, pageSize: 50, total: 1 },
  '/api/v1/sbom/images': { items: [sbomImage], page: 1, pageSize: 50, total: 1 },
  [`/api/v1/sbom/images/${IMAGE}`]: sbomImage,
};

async function mockSbomApi(page: Page): Promise<void> {
  await mockDashboardApi(page);
  // Registered last, so it answers the SBOM paths first.
  await page.route('**/api/v1/sbom/**', async (route) => {
    const url = new URL(route.request().url());
    const body = SBOM[url.pathname];
    await route.fulfill({
      status: body ? 200 : 404,
      contentType: 'application/json',
      body: JSON.stringify(body ?? { type: 'about:blank', title: 'Not Found', status: 404 }),
    });
  });
}

test.describe('SBOM area (web build, API mocked)', () => {
  test('opens the SBOM overview from the Overview group, then components and images', async ({
    page,
  }) => {
    const errors: string[] = [];
    page.on('console', (message) => {
      if (message.type() === 'error') errors.push(message.text());
    });
    await mockSbomApi(page);
    await page.goto('/');
    const nav = page.getByRole('navigation', { name: 'Main' });
    await nav.getByRole('list', { name: 'Overview' }).getByRole('link', { name: 'SBOM' }).click();
    await expect(page).toHaveURL(/\/sbom$/);
    await expect(page.getByRole('heading', { name: 'SBOM overview' })).toBeVisible();
    await nav.getByRole('button', { name: 'SBOM' }).click();
    const sbom = nav.getByRole('list', { name: 'SBOM' });
    await sbom.getByRole('link', { name: 'Components' }).click();
    await expect(page.getByRole('link', { name: 'Yes · 1' })).toHaveAttribute(
      'href',
      `/findings?imageId=${IMAGE}&q=libexample`,
    );
    await sbom.getByRole('link', { name: 'Images' }).click();
    await expect(
      page.getByRole('link', { name: `Download the CycloneDX SBOM of ${reference}` }),
    ).toHaveAttribute('href', `/api/v1/sbom/images/${IMAGE}/cyclonedx.json`);
    expect(errors).toEqual([]);
  });

  test('shows the overview counters and charts, and exports a namespace SBOM as PDF', async ({
    page,
  }) => {
    await mockSbomApi(page);
    await page.goto('/sbom');
    await expect(page.getByTestId('sbom-totals')).toContainText('License coverage');
    await expect(page.getByRole('img', { name: 'Components by type' })).toBeVisible();
    await expect(page.getByRole('list', { name: 'Components by type legend' })).toBeVisible();
    // The PDF is the complete SBOM of one namespace: disabled until both are selected.
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    await page.screenshot({ path: 'test-results/sbom-overview.png', fullPage: true });
    await page.goto(`/sbom?clusterId=${CLUSTER}&namespace=payments`);
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'href',
      `/api/v1/sbom/report.pdf?clusterId=${CLUSTER}&namespace=payments`,
    );
  });

  test('opens the SBOM tab of an image from a deep link', async ({ page }) => {
    await mockSbomApi(page);
    await page.goto(`/images/${IMAGE}?tab=sbom`);
    await expect(page.getByRole('tab', { name: 'SBOM' })).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByRole('link', { name: /Download CycloneDX/ })).toBeVisible();
    await expect(page.getByText('libexample', { exact: true })).toBeVisible();
    await page.getByRole('tab', { name: 'Vulnerabilities' }).click();
    await expect(page).toHaveURL(new RegExp(`/images/${IMAGE}$`));
  });
});
