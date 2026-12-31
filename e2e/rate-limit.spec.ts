import { expect, test } from '@playwright/test';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };

/**
 * Uses up the sign-in allowance of this address, which every other spec shares: it is a
 * project of its own that runs after them (playwright.config.ts).
 */
test('limits sign-in attempts per address with 429', async ({ request }) => {
  const attempt = () =>
    request.post('/api/v1/auth/login', {
      headers: CSRF,
      data: { username: 'rate-limit-probe', password: 'not-the-password-1' },
    });
  const statuses = await Promise.all(
    Array.from({ length: 15 }, attempt).map(async (r) => (await r).status()),
  );
  expect(statuses).toContain(429);
  expect(statuses.every((status) => status === 401 || status === 429)).toBe(true);
  // Let the bucket refill so the next run can sign in.
  await expect
    .poll(async () => (await attempt()).status(), { timeout: 30_000, intervals: [1_000] })
    .toBe(401);
});
