import type { Page } from '@playwright/test';

/** Signs in through the development Keycloak as alice, a platform admin (global-setup.ts). */
export async function signInAsAlice(page: Page): Promise<void> {
  await page.goto('/login');
  await page.getByRole('link', { name: /Sign in with Keycloak/ }).click();
  await page.waitForURL(/keycloak\.localhost:8180/);
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill('vulnfleet-dev-only');
  await page.locator('#kc-login').click();
  await page.waitForURL((url) => url.port === '8080' && url.pathname === '/');
}
