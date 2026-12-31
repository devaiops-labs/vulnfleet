import { expect, test } from '@playwright/test';
import { signInAsAlice } from './sign-in.js';
import { openSystem } from './system.js';

/** API tokens (docs/adr/0026) through the web origin, as a script would use them. */
test('an admin creates a token that reads reports, changes nothing, and stops when deleted', async ({
  page,
  playwright,
  baseURL,
}) => {
  await signInAsAlice(page);
  await openSystem(page, 'API tokens');
  const name = `e2e-${String(Date.now())}`;
  await page.getByRole('button', { name: 'New token' }).click();
  const form = page.getByRole('form', { name: 'New API token' });
  await form.getByLabel('Name').fill(name);
  await form.getByRole('radio', { name: /Every cluster/ }).check();
  await form.getByRole('button', { name: 'Create token' }).click();
  const shown = page.getByRole('region', { name: `Token ${name}` });
  const token = (await shown.getByLabel('API token', { exact: true }).textContent()) ?? '';
  expect(token).toMatch(/^vfl_[\w-]{43}$/);

  // No cookies: only the token.
  const script = await playwright.request.newContext({
    ...(baseURL ? { baseURL } : {}),
    extraHTTPHeaders: { Authorization: `Bearer ${token}` },
  });
  expect((await script.get('/api/v1/overview')).status()).toBe(200);
  expect((await script.get('/api/v1/admin/api-tokens')).status()).toBe(403);
  expect(
    (
      await script.post('/api/v1/admin/api-tokens', {
        data: {},
        headers: { 'X-Vulnfleet-CSRF': '1' },
      })
    ).status(),
  ).toBe(403);

  await shown.getByRole('button', { name: 'I have copied it' }).click();
  await expect(page.getByText(token)).toHaveCount(0);
  const row = page.getByRole('row').filter({ hasText: name });
  await row.getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('button', { name: `Delete ${name}` }).click();
  await expect(row).toHaveCount(0);
  expect((await script.get('/api/v1/overview')).status()).toBe(401);
  await script.dispose();
});
