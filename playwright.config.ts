import { defineConfig, devices } from '@playwright/test';

/**
 * End-to-end tests run against a running environment (default: docker compose).
 *   docker compose up --build -d && pnpm test:e2e
 * e2e/global-setup.ts creates a local admin (CLI in the api container), enables single
 * sign-on with the development Keycloak, and promotes alice.
 * E2E_BASE_URL overrides the target. E2E_BROWSER_CHANNEL=chrome uses an
 * installed Google Chrome instead of the Playwright-managed Chromium.
 */
const channel = process.env['E2E_BROWSER_CHANNEL'];

export default defineConfig({
  testDir: './e2e',
  globalSetup: './e2e/global-setup.ts',
  fullyParallel: true,
  forbidOnly: Boolean(process.env['CI']),
  retries: process.env['CI'] ? 1 : 0,
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: process.env['E2E_BASE_URL'] ?? 'http://localhost:8080',
    locale: 'en-US',
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      testIgnore: '**/rate-limit.spec.ts',
      use: { ...devices['Desktop Chrome'], ...(channel ? { channel } : {}) },
    },
    // Exhausts the sign-in limit on purpose: after the specs that sign in.
    { name: 'rate-limit', testMatch: '**/rate-limit.spec.ts', dependencies: ['chromium'] },
  ],
});
