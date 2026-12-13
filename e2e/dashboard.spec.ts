import { expect, test } from '@playwright/test';
import { ALPHA, mockDashboardApi } from './dashboard-mocks.js';

test.describe('dashboard (web build, API mocked)', () => {
  test('renders the overview, charts, and cluster drill-down without CSP violations', async ({
    page,
  }) => {
    const errors: string[] = [];
    page.on('console', (message) => {
      if (message.type() === 'error') errors.push(message.text());
    });
    await mockDashboardApi(page);
    await page.goto('/');
    await expect(
      page.getByRole('heading', { level: 1, name: 'Vulnerabilities', exact: true }),
    ).toBeVisible();
    await expect(page.getByRole('img', { name: /Critical 3, High 4/ }).first()).toBeVisible();
    await expect(page.getByRole('img', { name: /Occurrences by severity, 1 days/ })).toBeVisible();
    await page.getByRole('link', { name: 'Alpha production' }).click();
    await expect(page).toHaveURL(new RegExp(`/clusters/${ALPHA}$`));
    await expect(page.getByRole('link', { name: '(cluster-scoped)' })).toBeVisible();
    await page.getByRole('link', { name: 'payments' }).click();
    await expect(page).toHaveURL(/\/findings\?clusterId=.*&namespace=payments/);
    await expect(page.getByText('CVE-2099-0001')).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('serves deep links and keeps filters in the URL', async ({ page }) => {
    const requested = await mockDashboardApi(page);
    await page.goto('/findings?severity=CRITICAL');
    await expect(page.getByRole('button', { name: /Critical/, pressed: true })).toBeVisible();
    // Report text is shown as text: the injected markup does not run or render.
    await expect(page.getByText('<img src=x onerror=alert(1)>')).toBeVisible();
    await page.getByRole('button', { name: /High/ }).click();
    await expect(page).toHaveURL(/severity=CRITICAL%2CHIGH/);
    // The request follows the URL change: poll instead of checking once.
    await expect
      .poll(() => requested.some((path) => path.includes('severity=CRITICAL%2CHIGH')))
      .toBe(true);
    await expect(page.getByRole('link', { name: /Export CSV/ })).toHaveAttribute(
      'href',
      /\/api\/v1\/findings\/export\.csv\?severity=CRITICAL%2CHIGH/,
    );
  });

  test('collapses the side menu to icons with the arrow, and keeps it after a reload', async ({
    page,
  }) => {
    await mockDashboardApi(page);
    await page.goto('/');
    const nav = page.getByRole('navigation', { name: 'Main' });
    await expect(nav.getByRole('list', { name: 'Overview' })).toBeVisible();
    const menu = page.locator('#side-menu');
    const wide = (await menu.boundingBox())?.width ?? 0;
    await page.getByRole('button', { name: 'Collapse menu' }).click();
    await expect(nav.getByRole('list', { name: 'Overview' })).toHaveCount(0);
    expect((await menu.boundingBox())?.width ?? 0).toBeLessThan(wide / 2);
    await page.reload();
    await expect(page.getByRole('button', { name: 'Expand menu' })).toBeVisible();
    // A group icon opens the menu with that group expanded.
    await nav.getByRole('button', { name: 'Vulnerabilities' }).click();
    await nav
      .getByRole('list', { name: 'Vulnerabilities' })
      .getByRole('link', { name: 'Findings' })
      .click();
    await expect(page).toHaveURL(/\/findings$/);
    await expect(page.getByRole('button', { name: 'Collapse menu' })).toBeVisible();
  });

  test('offers the findings report as PDF once a cluster and a namespace are selected', async ({
    page,
  }) => {
    await mockDashboardApi(page);
    await page.goto('/findings');
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'aria-disabled',
      'true',
    );
    await page.goto(`/findings?clusterId=${ALPHA}&namespace=payments`);
    await expect(page.getByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'href',
      `/api/v1/findings/report.pdf?clusterId=${ALPHA}&namespace=payments`,
    );
  });

  test('uses the full screen width and keeps short table cells on one line', async ({ page }) => {
    await mockDashboardApi(page);
    await page.setViewportSize({ width: 1920, height: 1080 });
    await page.goto('/findings');
    await expect(page.getByText('CVE-2099-0001')).toBeVisible();
    // The content spans the window next to the side menu; only the side padding is left
    // around the table.
    const main = await page.getByRole('main').boundingBox();
    const menu = await page.locator('#side-menu').boundingBox();
    expect((main?.x ?? 0) + (main?.width ?? 0)).toBe(1920);
    expect(main?.x).toBe(menu?.width);
    const table = await page.getByRole('table').boundingBox();
    expect(table?.width ?? 0).toBeGreaterThan(1920 - (menu?.width ?? 0) - 120);
    for (const header of await page.getByRole('columnheader').all()) {
      const box = await header.boundingBox();
      expect(box?.height ?? 0).toBeLessThan(44);
    }

    // On a narrow screen the page itself never scrolls sideways; only the table may.
    await page.setViewportSize({ width: 390, height: 844 });
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBe(0);
  });

  test('shows installed and fixed versions, ecosystems, and image details', async ({ page }) => {
    await mockDashboardApi(page);
    await page.setViewportSize({ width: 1600, height: 900 });
    await page.goto('/findings');
    const jdk = page.getByRole('row').filter({ hasText: 'CVE-2026-114938' });
    await expect(
      jdk.getByRole('cell', { name: '1:21.0.13.0.9-1.2.el9', exact: true }),
    ).toBeVisible();
    await expect(jdk.getByText('Fixed in 1:21.0.13.1.2-1.2.el9')).toBeVisible();
    await expect(jdk.getByText('rpm', { exact: true })).toBeVisible();
    await expect(jdk.getByText('redhat 9.9')).toBeVisible();
    const guava = page.getByRole('row').filter({ hasText: 'CVE-2026-102554' });
    await expect(guava.getByText('No fix yet')).toBeVisible();
    await expect(guava.getByText('maven', { exact: true })).toBeVisible();

    await page.goto('/vulnerabilities');
    const row = page.getByRole('row').filter({ hasText: 'CVE-2026-114938' });
    await expect(row.getByText('java-21-openjdk-headless')).toBeVisible();
    await expect(row.getByText('Fixed in 1:21.0.13.1.2-1.2.el9')).toBeVisible();
    await expect(row.getByText('Nov 17, 2026')).toBeVisible();

    await row.getByRole('link', { name: 'CVE-2026-114938' }).click();
    const packages = page.getByRole('region', { name: 'Affected packages' });
    await expect(packages.getByRole('link', { name: 'java-21-openjdk-headless' })).toBeVisible();
    await expect(packages.getByText('Fixed in 1:21.0.13.1.2-1.2.el9')).toBeVisible();
    await expect(page.getByText(/Last modified Nov 24, 2026/)).toBeVisible();

    // The advisory is a compact button, opened in a new tab; the rest of its row is not a link.
    const details = page.getByRole('link', { name: /View CVE details/ });
    await expect(details).toHaveAttribute('href', 'https://avd.aquasec.com/nvd/cve-2026-114938');
    await expect(details).toHaveAttribute('target', '_blank');
    await expect(details).toHaveAttribute('rel', 'noopener noreferrer');
    const box = await details.boundingBox();
    expect(box?.width ?? 0).toBeLessThan(250);
    // Clicking far to the right on the same row opens nothing.
    const url = page.url();
    await page.mouse.click(1200, (box?.y ?? 0) + (box?.height ?? 0) / 2);
    await page.waitForTimeout(300);
    expect(page.context().pages()).toHaveLength(1);
    expect(page.url()).toBe(url);

    await page.goto('/images');
    const image = page.getByRole('row').filter({ hasText: 'example/keycloak:26.8.2' });
    await expect(image.getByText('redhat 9.9')).toBeVisible();
    await expect(image.getByText('sha256:9a535ae7a428…')).toBeVisible();
    await expect(image.getByText('Trivy 0.69.3')).toBeVisible();
  });

  test('names the image when findings are filtered to it, and clears the filter', async ({
    page,
  }) => {
    await mockDashboardApi(page);
    await page.goto('/images');
    // The Images page opens the image page; its findings are on the Findings page.
    const link = page.getByRole('link', { name: /example\/keycloak:26\.8\.2/ });
    const href = (await link.getAttribute('href')) ?? '';
    expect(href).toMatch(/^\/images\/[0-9a-f-]{36}$/);
    await page.goto(`/findings?imageId=${href.split('/').pop() ?? ''}`);
    await expect(page).toHaveURL(/\/findings\?imageId=/);
    const context = page.getByRole('region', { name: 'Image filter' });
    await expect(context).toContainText('Showing findings for image');
    await expect(context).toContainText(
      '123456789012.dkr.ecr.us-east-1.amazonaws.com/example/keycloak:26.8.2',
    );
    await expect(context).toContainText('redhat 9.9');
    await expect(context.getByRole('img', { name: /Critical 1, High 5/ })).toBeVisible();
    await context.getByRole('button', { name: 'Clear image filter' }).click();
    await expect(page).toHaveURL(/\/findings$/);
    await expect(context).toBeHidden();

    // An unknown image (or one outside the caller's scope) is explained, not an empty list.
    await page.goto('/findings?imageId=00000000-0000-4000-8000-000000000999');
    await expect(page.getByRole('alert')).toContainText('This image does not exist');
    await expect(page.getByRole('table')).toBeHidden();
  });
});
