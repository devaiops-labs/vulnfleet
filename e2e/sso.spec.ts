import { expect, test } from '@playwright/test';
import { E2E_ADMIN, KEYCLOAK } from './global-setup.js';
import { openSystem } from './system.js';

/**
 * System > Settings > Single sign on against the compose environment (configured by
 * e2e/global-setup.ts). Read-only here: other spec files sign in through Keycloak in
 * parallel, so the settings are not changed.
 */
test.describe('single sign-on settings', () => {
  test('an admin sees the provider, the addresses to register, and tests the connection', async ({
    page,
  }) => {
    await page.goto('/login?local=1');
    await page.getByLabel('Username').fill(E2E_ADMIN.username);
    await page.getByLabel('Password').fill(E2E_ADMIN.password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await openSystem(page, 'Single sign on');

    await expect(page.getByRole('heading', { name: 'Single sign on' })).toBeVisible();
    await expect(page.getByText('Enabled', { exact: true })).toBeVisible();
    await expect(page.getByRole('radio', { name: /Keycloak \(OpenID Connect\)/ })).toBeChecked();
    await expect(page.getByText('http://localhost:8080/api/v1/auth/oidc/callback')).toBeVisible();
    const form = page.getByRole('form', { name: 'Single sign on' });
    await expect(form.getByLabel('Issuer URL')).toHaveValue(KEYCLOAK.issuerUrl);
    // The stored secret is never sent to the browser.
    await expect(form.getByLabel('Client secret')).toHaveValue('');
    expect(await page.content()).not.toContain(KEYCLOAK.clientSecret);

    await form.getByRole('button', { name: 'Test connection' }).click();
    await expect(page.getByRole('status', { name: 'Connection test result' })).toContainText(
      'Connection test passed.',
    );
  });

  test('automatic redirect shows a loading screen, never the sign-in card', async ({ page }) => {
    // Only this page sees automatic redirect on: the shared settings are not changed.
    await page.route('**/api/v1/auth/config', async (route) => {
      const response = await route.fetch();
      const config = (await response.json()) as { oidc: Record<string, unknown> };
      await route.fulfill({
        response,
        json: { ...config, oidc: { ...config.oidc, autoRedirect: true } },
      });
    });
    // 204 leaves the browser on the page, as while the provider has not answered yet.
    const redirects: string[] = [];
    await page.route('**/api/v1/auth/oidc/login?**', async (route) => {
      redirects.push(new URL(route.request().url()).search);
      await route.fulfill({ status: 204 });
    });
    await page.goto('/findings');
    await expect(page.getByRole('heading', { name: 'Redirecting to sign-in' })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Sign in', exact: true })).toHaveCount(0);
    await expect(page.getByRole('navigation', { name: 'Main' })).toHaveCount(0);
    expect(redirects).toEqual(['?returnTo=%2Ffindings']);
    // It takes long: the page offers to continue by hand.
    await page.unroute('**/api/v1/auth/oidc/login?**');
    await page.getByRole('link', { name: 'Continue to sign-in' }).click({ timeout: 10_000 });
    await page.waitForURL(/keycloak\.localhost:8180/);
  });

  test('a new Keycloak user signs in without any access', async ({ page }) => {
    await page.goto('/login');
    await page.getByRole('link', { name: KEYCLOAK.buttonLabel }).click();
    await page.waitForURL(/keycloak\.localhost:8180/);
    await page.locator('#username').fill('bob');
    await page.locator('#password').fill(KEYCLOAK.password);
    await page.locator('#kc-login').click();
    await page.waitForURL((url) => url.port === '8080' && url.pathname === '/');
    await page.getByTestId('current-user').click();
    await expect(page.getByTestId('user-menu')).not.toContainText('Platform admin');
    await expect(page.getByTestId('user-menu')).toContainText('Access');
    await page.keyboard.press('Escape');
    await expect(
      page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name: 'System' }),
    ).toHaveCount(0);
    expect((await page.request.get('/api/v1/admin/settings/sso')).status()).toBe(403);
    const overview = (await (await page.request.get('/api/v1/overview')).json()) as {
      clusters: unknown[];
    };
    expect(overview.clusters).toEqual([]);
  });
});
