import { spawnSync } from 'node:child_process';
import { chromium, type FullConfig, type Page } from '@playwright/test';

/**
 * Prepares the docker compose environment for the end-to-end tests, the way an operator
 * would since 0.3.0:
 *   1. a local platform admin, created with the CLI in the api container;
 *   2. single sign-on with the development Keycloak, configured in System > Settings >
 *      Single sign on (through its API);
 *   3. alice signs in once and the admin promotes her: single sign-on users start without
 *      any role, so the specs that act as an admin (alice) need this explicit step.
 * Idempotent: running the suite again keeps what is already there.
 */
export const E2E_ADMIN = {
  username: 'e2e-admin',
  password: process.env['E2E_ADMIN_PASSWORD'] ?? 'e2e-admin-dev-only-password',
};
export const KEYCLOAK = {
  issuerUrl: 'http://keycloak.localhost:8180/realms/vulnfleet',
  clientId: 'vulnfleet',
  clientSecret: 'vulnfleet-dev-only-client-secret',
  password: 'vulnfleet-dev-only',
  buttonLabel: 'Sign in with Keycloak (development)',
};
const CSRF = { 'X-Vulnfleet-CSRF': '1' };

function createLocalAdmin(): void {
  const result = spawnSync(
    'docker',
    [
      'compose',
      'exec',
      '-T',
      'api',
      'node',
      'dist/cli.js',
      'users',
      'create',
      '--username',
      E2E_ADMIN.username,
      '--admin',
    ],
    { input: E2E_ADMIN.password, encoding: 'utf8' },
  );
  if (result.status !== 0 && !`${result.stdout}${result.stderr}`.includes('already exists')) {
    throw new Error(`Could not create the e2e admin: ${result.stderr || String(result.error)}`);
  }
}

async function signInLocal(page: Page): Promise<void> {
  await page.goto('/login?local=1');
  await page.getByLabel('Username').fill(E2E_ADMIN.username);
  await page.getByLabel('Password').fill(E2E_ADMIN.password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.waitForURL((url) => url.pathname === '/');
}

export default async function globalSetup(config: FullConfig): Promise<void> {
  const baseURL = config.projects[0]?.use.baseURL ?? 'http://localhost:8080';
  createLocalAdmin();
  const browser = await chromium.launch();
  try {
    const admin = await browser.newPage({ baseURL });
    await signInLocal(admin);
    const saved = await admin.request.put('/api/v1/admin/settings/sso', {
      headers: CSRF,
      data: {
        type: 'keycloak-oidc',
        enabled: true,
        issuerUrl: KEYCLOAK.issuerUrl,
        clientId: KEYCLOAK.clientId,
        clientSecret: KEYCLOAK.clientSecret,
        buttonLabel: KEYCLOAK.buttonLabel,
        autoRedirect: false,
      },
    });
    if (!saved.ok()) throw new Error(`Single sign-on setup failed: ${await saved.text()}`);

    const alice = await browser.newPage({ baseURL });
    await alice.goto('/login');
    await alice.getByRole('link', { name: KEYCLOAK.buttonLabel }).click();
    await alice.waitForURL(/keycloak\.localhost:8180/);
    await alice.locator('#username').fill('alice');
    await alice.locator('#password').fill(KEYCLOAK.password);
    await alice.locator('#kc-login').click();
    await alice.waitForURL((url) => url.port === '8080' && url.pathname === '/');

    const users = (await (
      await admin.request.get('/api/v1/admin/users?provider=oidc&search=alice')
    ).json()) as { items: { id: string; username: string }[] };
    const id = users.items.find((user) => user.username === 'alice')?.id;
    if (!id) throw new Error('alice did not appear after signing in');
    const promoted = await admin.request.patch(`/api/v1/admin/users/${id}`, {
      headers: CSRF,
      data: { isPlatformAdmin: true },
    });
    if (!promoted.ok()) throw new Error(`Could not promote alice: ${await promoted.text()}`);
  } finally {
    await browser.close();
  }
}
