import { expect, test } from '@playwright/test';
import { BRAND } from '@vulnfleet/shared';
import { mockDashboardApi } from './dashboard-mocks.js';

test.describe('foundation', () => {
  test('shows branding and the overview without CSP violations', async ({ page }) => {
    const consoleErrors: string[] = [];
    page.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });

    await mockDashboardApi(page);
    await page.goto('/');

    await expect(page.getByRole('link', { name: `${BRAND.name} home` })).toBeVisible();
    await expect(page.getByTestId('tagline')).toHaveText(BRAND.tagline);
    await expect(
      page.getByRole('heading', { level: 1, name: 'Vulnerabilities', exact: true }),
    ).toBeVisible();
    await expect(page.getByTestId('app-footer')).toHaveText(/not affiliated with Aqua Security/);
    expect(consoleErrors).toEqual([]);
  });

  test('switches between light and dark themes', async ({ page }) => {
    await mockDashboardApi(page);
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto('/');
    const html = page.locator('html');
    await expect(html).not.toHaveClass(/dark/);
    await page.getByTestId('current-user').click();
    await page.getByRole('menuitemradio', { name: 'Dark' }).click();
    await expect(page.getByRole('menuitemradio', { name: 'Dark' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    await expect(html).toHaveClass(/dark/);
    await page.reload();
    await expect(html).toHaveClass(/dark/);
  });

  test('renders the not-found page for unknown routes', async ({ page }) => {
    await mockDashboardApi(page);
    await page.goto('/does/not/exist');
    await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible();
  });

  test('exposes health endpoints through the web origin', async ({ request }) => {
    expect((await request.get('/health/live')).status()).toBe(200);
    const ready = await request.get('/health/ready');
    expect(ready.status()).toBe(200);
    expect(await ready.json()).toMatchObject({ status: 'up' });
  });

  test('keeps the API closed without a session (AUTH_MODE=session)', async ({ request }) => {
    expect((await request.get('/api/v1/overview')).status()).toBe(401);
    expect((await request.get('/api/v1/findings/export.csv')).status()).toBe(401);
    expect((await request.get('/api/v1/findings/report.pdf')).status()).toBe(401);
    expect((await request.get('/api/v1/sbom/report.pdf')).status()).toBe(401);
    expect((await request.get('/api/v1/secrets/report.pdf')).status()).toBe(401);
    expect((await request.get('/api/v1/secrets/findings/export.csv')).status()).toBe(401);
    expect((await request.get('/api/v1/config-audit/report.pdf')).status()).toBe(401);
    expect((await request.get('/api/v1/config-audit/findings/export.csv')).status()).toBe(401);
    expect((await request.get('/api/v1/admin/users')).status()).toBe(401);
    expect((await request.get('/api/v1/auth/config')).status()).toBe(200);
  });

  test('sends signed-out visitors to the login page', async ({ page }) => {
    await page.goto('/findings');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    expect(new URL(page.url()).pathname).toBe('/login');
    expect(new URL(page.url()).searchParams.get('returnTo')).toBe('/findings');
  });

  test('serves security headers on the SPA', async ({ request }) => {
    const response = await request.get('/');
    const headers = response.headers();
    expect(headers['content-security-policy']).toContain("default-src 'self'");
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['x-content-type-options']).toBe('nosniff');
  });
});
