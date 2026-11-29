import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';

/**
 * Groups and grants through the admin screens, against the compose environment. Clusters
 * point at an unreachable private address: registration does not need the cluster, and
 * the overview lists every cluster the user may see, with or without reports.
 */
const CA = readFileSync(
  new URL('../apps/api/test/fixtures/tls/test-ca.crt', import.meta.url),
  'utf8',
);
const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const suffix = randomBytes(3).toString('hex');
const granted = `e2e-granted-${suffix}`;
const hidden = `e2e-hidden-${suffix}`;
const group = `e2e-team-${suffix}`;
const viewer = `viewer-${suffix}`;
const password = `viewer-pass-${randomBytes(6).toString('hex')}`;

async function signInAsAlice(page: Page) {
  await page.goto('/login');
  await page.getByRole('link', { name: 'Sign in with Keycloak (development)' }).click();
  await page.waitForURL(/keycloak\.localhost:8180/);
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill('vulnfleet-dev-only');
  await page.locator('#kc-login').click();
  await page.waitForURL((url) => url.port === '8080' && url.pathname === '/');
}

test.describe.configure({ mode: 'serial' });

test.describe('groups and grants', () => {
  test('an admin registers clusters, creates a group, a member and a namespace grant', async ({
    page,
  }) => {
    await signInAsAlice(page);
    for (const name of [granted, hidden]) {
      const response = await page.request.post('/api/v1/admin/clusters', {
        headers: CSRF,
        data: {
          name,
          displayName: name,
          apiUrl: 'https://10.255.0.1:6443',
          caCertPem: CA,
          token: `e2e-token-${randomBytes(16).toString('hex')}`,
          enabled: false,
        },
      });
      expect(response.status()).toBe(201);
    }
    const user = await page.request.post('/api/v1/admin/users', {
      headers: CSRF,
      data: { username: viewer, displayName: 'Vera Viewer', password, mustChangePassword: false },
    });
    expect(user.status()).toBe(201);

    // The clusters screen lists them without ever showing a token.
    await page
      .getByRole('navigation', { name: 'Main' })
      .getByRole('link', { name: 'Clusters' })
      .click();
    await expect(page.getByRole('link', { name: granted })).toBeVisible();
    await expect(page.getByText(/e2e-token-/)).toHaveCount(0);

    // Side-by-side fields line up even when only one of them has a hint below it.
    await page.getByRole('button', { name: 'Register cluster' }).click();
    const form = page.getByRole('form', { name: 'Register a cluster' });
    const top = async (label: string) =>
      (await form.getByLabel(label, { exact: true }).boundingBox())?.y;
    expect(await top('Display name')).toBe(await top('Name'));
    expect(await top('Sync every (minutes)')).toBe(await top('API server URL'));
    await expect(form.getByText(/Required\. The certificate authority/)).toBeVisible();

    await page
      .getByRole('navigation', { name: 'Main' })
      .getByRole('link', { name: 'Groups' })
      .click();
    await page.getByRole('button', { name: 'New group' }).click();
    const create = page.getByRole('form', { name: 'New group' });
    await create.getByLabel('Name').fill(group);
    await create.getByRole('button', { name: 'Create group' }).click();
    await expect(page.getByRole('heading', { name: group })).toBeVisible();
    // The back link is only as wide as its text, not the whole row.
    const back = await page.getByRole('main').getByRole('link', { name: 'Groups' }).boundingBox();
    expect(back?.width ?? 0).toBeLessThan(200);

    const grant = page.getByRole('form', { name: 'New grant' });
    await grant.getByLabel('Cluster').selectOption({ label: `${granted} (${granted})` });
    await grant.getByLabel('Namespace').fill('payments');
    await grant.getByRole('button', { name: 'Add grant' }).click();
    await expect(
      page.getByRole('button', { name: `Remove grant ${granted}/payments` }),
    ).toBeVisible();

    await page.getByLabel('Find a user to add').fill(viewer);
    await page.getByRole('button', { name: `Add ${viewer}` }).click();
    await expect(page.getByRole('button', { name: `Remove ${viewer}` })).toBeVisible();

    // The user's effective access, as the Users screen shows it.
    await page
      .getByRole('navigation', { name: 'Main' })
      .getByRole('link', { name: 'Users' })
      .click();
    const row = page.getByRole('row').filter({ hasText: viewer });
    await row.getByRole('button', { name: 'Access' }).click();
    await expect(page.getByLabel(`Access of ${viewer}`)).toContainText(`${granted}/payments`);

    // Every change is in the audit log.
    await page
      .getByRole('navigation', { name: 'Main' })
      .getByRole('link', { name: 'Audit' })
      .click();
    await page.getByLabel('Action').selectOption({ label: 'Grants' });
    await expect(page.getByRole('cell', { name: 'grant.created' }).first()).toBeVisible();
  });

  test('the member sees the granted cluster only', async ({ page }) => {
    await page.goto('/login');
    await page.getByLabel('Username').fill(viewer);
    await page.getByLabel('Password').fill(password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByTestId('current-user')).toContainText('Vera Viewer');

    const overview = await page.request.get('/api/v1/overview');
    const names = ((await overview.json()) as { clusters: { name: string }[] }).clusters.map(
      (cluster) => cluster.name,
    );
    expect(names).toContain(granted);
    expect(names).not.toContain(hidden);
    await expect(page.getByText(granted).first()).toBeVisible();
    await expect(page.getByText(hidden)).toHaveCount(0);
    expect((await page.request.get('/api/v1/admin/groups')).status()).toBe(403);
  });

  test('removing the member takes the access away at once', async ({ page }) => {
    await signInAsAlice(page);
    const groups = (await (
      await page.request.get(`/api/v1/admin/groups?search=${group}`)
    ).json()) as { items: { id: string }[] };
    const users = (await (
      await page.request.get(`/api/v1/admin/users?search=${viewer}`)
    ).json()) as { items: { id: string }[] };
    const groupId = groups.items[0]?.id ?? '';
    const userId = users.items[0]?.id ?? '';
    expect(
      (
        await page.request.delete(`/api/v1/admin/groups/${groupId}/members/${userId}`, {
          headers: CSRF,
        })
      ).status(),
    ).toBe(204);

    const context = await page
      .context()
      .browser()
      ?.newContext({ baseURL: 'http://localhost:8080' });
    const other = await context?.newPage();
    if (!other || !context) throw new Error('no browser context');
    await other.goto('/login');
    await other.getByLabel('Username').fill(viewer);
    await other.getByLabel('Password').fill(password);
    await other.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(other.getByTestId('current-user')).toBeVisible();
    const body = (await (await other.request.get('/api/v1/overview')).json()) as {
      clusters: unknown[];
    };
    expect(body.clusters).toEqual([]);
    await context.close();
  });
});
