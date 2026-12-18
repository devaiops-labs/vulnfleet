import { randomBytes } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { openSystem } from './system.js';

/**
 * Real sign-in against the compose environment: the development Keycloak realm
 * (deploy/keycloak) for single sign-on, and a local account created from the Users screen.
 * alice was promoted to platform admin by e2e/global-setup.ts; bob was not: single sign-on
 * users start without any role.
 */
const KEYCLOAK_PASSWORD = 'vulnfleet-dev-only';
const SSO_BUTTON = 'Sign in with Keycloak (development)';

async function keycloakSignIn(page: Page, username: string) {
  await page.goto('/login');
  await page.getByRole('link', { name: SSO_BUTTON }).click();
  await page.waitForURL(/keycloak\.localhost:8180/);
  await page.locator('#username').fill(username);
  await page.locator('#password').fill(KEYCLOAK_PASSWORD);
  await page.locator('#kc-login').click();
  await page.waitForURL((url) => url.port === '8080' && url.pathname === '/');
}

test.describe.configure({ mode: 'serial' });

test.describe('authentication', () => {
  const carol = `carol-${randomBytes(3).toString('hex')}`;
  const temporary = `temporary-${randomBytes(6).toString('hex')}`;
  const chosen = `chosen-${randomBytes(8).toString('hex')}`;

  test('the login page offers single sign-on and local accounts', async ({ page }) => {
    await page.goto('/login');
    await expect(page.getByRole('link', { name: SSO_BUTTON })).toBeVisible();
    await expect(page.getByRole('form', { name: 'Local account' })).toBeVisible();
  });

  test('a wrong local password gets a generic error', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Username').fill('nobody');
    await page.getByLabel('Password').fill('wrong-password-123');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('alert')).toHaveText('Invalid username or password.');
  });

  test('alice signs in with Keycloak and creates a local user', async ({ page }) => {
    await keycloakSignIn(page, 'alice');
    await expect(page.getByTestId('current-user')).toContainText('Alice Example');
    await page.getByTestId('current-user').click();
    await expect(page.getByTestId('user-menu')).toContainText('Single sign-on');
    await expect(page.getByTestId('user-menu')).toContainText('Platform admin');
    await page.keyboard.press('Escape');
    await openSystem(page, 'Users');
    await expect(page.getByRole('heading', { name: 'Users' })).toBeVisible();

    await page.getByRole('button', { name: 'New local user' }).click();
    const form = page.getByRole('form', { name: 'New local user' });
    await form.getByLabel('Username').fill(carol);
    await form.getByLabel('Display name').fill('Carol Local');
    await form.getByLabel('Temporary password').fill(temporary);
    await form.getByRole('button', { name: 'Create user' }).click();
    await expect(
      page.getByRole('status').filter({ hasText: `Created local user ${carol}.` }),
    ).toBeVisible();
    const row = page.getByRole('row').filter({ hasText: carol });
    await expect(row).toContainText('Must change password');

    // Signing out also ends the Keycloak session, then comes back to the login page.
    await page.getByTestId('current-user').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.waitForURL((url) => url.port === '8080' && url.pathname === '/login');
    await page.getByRole('link', { name: SSO_BUTTON }).click();
    await expect(page.locator('#username')).toBeVisible();
  });

  test('carol changes the temporary password and sees no data and no admin screens', async ({
    page,
  }) => {
    await page.goto('/login');
    await page.getByLabel('Username').fill(carol);
    await page.getByLabel('Password').fill(temporary);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Change your password' })).toBeVisible();

    await page.getByLabel('Current password').fill(temporary);
    await page.getByLabel('New password', { exact: true }).fill(chosen);
    await page.getByLabel('Repeat the new password').fill(chosen);
    await page.getByRole('button', { name: 'Change password' }).click();

    await expect(page.getByTestId('current-user')).toContainText('Carol Local');
    await page.getByTestId('current-user').click();
    await expect(page.getByTestId('user-menu')).toContainText('Local account');
    await page.keyboard.press('Escape');
    await expect(
      page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name: 'System' }),
    ).toHaveCount(0);
    expect((await page.request.get('/api/v1/admin/users')).status()).toBe(403);

    await page.getByTestId('current-user').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.waitForURL((url) => url.pathname === '/login');
    expect((await page.request.get('/api/v1/auth/me')).status()).toBe(401);
  });

  test('bob signs in with Keycloak without admin rights', async ({ page }) => {
    await keycloakSignIn(page, 'bob');
    await expect(page.getByTestId('current-user')).toContainText('Bob Viewer');
    await page.getByTestId('current-user').click();
    await expect(page.getByTestId('user-menu')).not.toContainText('Platform admin');
    await expect(page.getByTestId('user-menu')).toContainText('Access');
    await page.keyboard.press('Escape');
    expect((await page.request.get('/api/v1/admin/users')).status()).toBe(403);
  });

  test('a session cookie is HttpOnly, SameSite=Lax and Secure', async ({ page, context }) => {
    await page.goto('/login');
    await page.getByLabel('Username').fill(carol);
    await page.getByLabel('Password').fill(chosen);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByTestId('current-user')).toBeVisible();
    const cookie = (await context.cookies()).find((item) =>
      item.name.includes('vulnfleet_session'),
    );
    expect(cookie).toMatchObject({
      name: '__Host-vulnfleet_session',
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
      path: '/',
    });
  });
});
