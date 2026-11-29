import { expect, test, type Page } from '@playwright/test';
import { logoPng } from './images.js';

/**
 * Branding against the compose environment, as alice (platform admin through Keycloak).
 * Changes the installation's branding, so the file runs serially and resets at the end.
 */
const CSRF = { 'X-Vulnfleet-CSRF': '1' };

async function signInAsAlice(page: Page) {
  await page.goto('/login');
  await page.getByRole('link', { name: /Sign in with Keycloak/ }).click();
  await page.waitForURL(/keycloak\.localhost:8180/);
  await page.locator('#username').fill('alice');
  await page.locator('#password').fill('vulnfleet-dev-only');
  await page.locator('#kc-login').click();
  await page.waitForURL((url) => url.port === '8080' && url.pathname === '/');
}

test.describe.configure({ mode: 'serial' });

test.describe('branding', () => {
  test.afterAll(async ({ browser }) => {
    const page = await browser.newPage();
    await signInAsAlice(page);
    await page.request.post('/api/v1/admin/branding/reset', { headers: CSRF });
    await page.close();
  });

  test('an admin rebrands the portal with a live preview, and everyone sees it', async ({
    page,
  }) => {
    await signInAsAlice(page);
    await page
      .getByRole('navigation', { name: 'Main' })
      .getByRole('link', { name: 'Branding' })
      .click();
    const form = page.getByRole('form', { name: 'Branding settings' });
    const preview = page.getByTestId('branding-preview');

    await form.getByLabel('Product name').fill('Acme Security');
    await form.getByLabel('Tagline').fill('All our clusters, one view.');
    await form.getByLabel('Sign-in message').fill('Authorized use only.\nQuestions: #sec-platform');
    await form.getByLabel(/Use a custom accent color/).check();
    await form.getByLabel('Accent color (hex)').fill('#fde68a');
    await expect(form.getByText(/On the light theme: .*needs 3:1/)).toBeVisible();
    await expect(form.getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await form.getByLabel('Accent color (hex)').fill('#2563eb');
    await form.getByLabel('Default theme').selectOption('dark');
    // The preview follows the draft; the page keeps its colors until saved.
    await expect(preview).toContainText('Acme Security');
    await expect(preview).toContainText('Authorized use only.');
    await expect(preview).toHaveCSS('--primary', '#2563eb');
    await expect(page.getByRole('link', { name: 'Acme Security home' })).toHaveCount(0);

    await form.getByRole('button', { name: 'Save changes' }).click();
    await expect(form.getByRole('status')).toContainText('Saved');
    await expect(page.getByRole('link', { name: 'Acme Security home' })).toBeVisible();
    await expect(page).toHaveTitle('Acme Security');

    // A logo, uploaded as soon as it is chosen; SVG is refused.
    await page.getByLabel('Upload logo, light theme').setInputFiles({
      name: 'acme.png',
      mimeType: 'image/png',
      buffer: logoPng(160, 40, [37, 99, 235]),
    });
    await expect(page.getByRole('img', { name: 'Current logo, light theme' })).toBeVisible();
    await expect(page.getByTestId('brand-logo').first()).toBeVisible();
    await page.getByLabel('Upload favicon').setInputFiles({
      name: 'evil.svg',
      mimeType: 'image/svg+xml',
      buffer: Buffer.from(
        '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
      ),
    });
    await expect(page.getByRole('group', { name: 'Favicon' }).getByRole('alert')).toContainText(
      'SVG is not accepted',
    );

    // The logo is served with headers that never let it run as a document.
    const logoUrl = await page.getByTestId('brand-logo').first().getAttribute('src');
    const logo = await page.request.get(logoUrl ?? '');
    expect(logo.headers()['content-type']).toBe('image/png');
    expect(logo.headers()['x-content-type-options']).toBe('nosniff');
    expect(logo.headers()['content-security-policy']).toBe("default-src 'none'; sandbox");

    // Recorded in the audit log.
    await page
      .getByRole('navigation', { name: 'Main' })
      .getByRole('link', { name: 'Audit' })
      .click();
    await page.getByLabel('Action').selectOption({ label: 'Branding' });
    await expect(page.getByRole('cell', { name: 'branding.asset_uploaded' }).first()).toBeVisible();
    await expect(page.getByRole('cell', { name: 'branding.updated' }).first()).toBeVisible();
  });

  test('the sign-in page shows the branding before anyone signs in', async ({ page }) => {
    await page.goto('/login');
    await expect(page.getByText('Acme Security', { exact: true })).toBeVisible();
    await expect(page.getByTestId('login-message')).toHaveText(
      'Authorized use only.\nQuestions: #sec-platform',
    );
    await expect(page.getByTestId('brand-logo')).toBeVisible();
    // Default theme: dark, for a visitor who has not picked one.
    await expect(page.locator('html')).toHaveClass(/dark/);
    await expect(page.locator('html')).toHaveCSS('--primary', '#2563eb');
    await expect(page.getByText(/Powered by Vulnfleet/)).toHaveCount(0); // no footer on sign-in
  });

  test('an extreme branding (very wide logo, long texts) never breaks a layout', async ({
    page,
    browser,
  }) => {
    await signInAsAlice(page);
    const longName = 'Acme Global Cloud Security Platform Ops'; // 39 of 40 characters
    const longTagline =
      'Every vulnerability report from every Kubernetes cluster we run, in one place: https://security.example.com/a-very-long-unbroken-path';
    await page.request.put('/api/v1/admin/branding', {
      headers: CSRF,
      data: {
        productName: longName,
        tagline: longTagline.slice(0, 120),
        accentColor: '#2563eb',
        defaultTheme: 'system',
        loginMessage:
          `${'This system is for authorized use only. Activity is monitored and logged. '.repeat(6)}Reference: SECURITY-POLICY-${'X'.repeat(60)}`.slice(
            0,
            500,
          ),
      },
    });
    await page.request.put('/api/v1/admin/branding/assets/logo-light', {
      headers: { ...CSRF, 'Content-Type': 'image/png' },
      data: logoPng(1600, 200, [37, 99, 235]),
    });

    const noPageOverflow = async (target: Page) => {
      const width = await target.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(width).toBe(0);
    };

    for (const viewport of [
      { width: 1280, height: 900 },
      { width: 390, height: 844 },
    ]) {
      const visitor = await browser.newPage({ viewport, colorScheme: 'light' });
      await visitor.goto('/login');
      const card = visitor.locator('main section').first();
      await expect(visitor.getByText(longName)).toBeVisible();
      await expect(visitor.getByTestId('brand-logo')).toBeVisible();
      await noPageOverflow(visitor);
      const cardBox = await card.boundingBox();
      const logoBox = await visitor.getByTestId('brand-logo').boundingBox();
      // The card grows to 32rem on wider screens; the logo stays inside it.
      if (viewport.width >= 640) expect(Math.round(cardBox?.width ?? 0)).toBe(512);
      expect(logoBox?.x ?? 0).toBeGreaterThanOrEqual(cardBox?.x ?? 0);
      expect((logoBox?.x ?? 0) + (logoBox?.width ?? 0)).toBeLessThanOrEqual(
        (cardBox?.x ?? 0) + (cardBox?.width ?? 0),
      );
      await visitor.screenshot({
        path: `test-results/branding-extreme-login-${String(viewport.width)}.png`,
        fullPage: true,
      });
      await visitor.close();
    }

    // App header: the long name is cut with an ellipsis, the menu stays reachable.
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('/admin/branding');
    const home = page.getByRole('link', { name: `${longName} home` });
    await expect(home).toHaveAttribute('title', longName);
    await expect(
      page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Overview' }),
    ).toBeVisible();
    await noPageOverflow(page);
    // Preview: nothing spills out of its frame.
    const preview = page.getByTestId('branding-preview');
    const overflow = await preview.evaluate((element) => element.scrollWidth - element.clientWidth);
    expect(overflow).toBe(0);
    await page.screenshot({ path: 'test-results/branding-extreme-admin.png', fullPage: true });
  });

  test('reset to defaults brings the built-in branding back', async ({ page }) => {
    await signInAsAlice(page);
    await page.goto('/admin/branding');
    await page.getByRole('button', { name: 'Reset to defaults' }).click();
    await page.getByRole('button', { name: 'Reset branding' }).click();
    await expect(page.getByRole('link', { name: 'Vulnfleet home' })).toBeVisible();
    await expect(page.getByRole('img', { name: 'Current logo, light theme' })).toHaveCount(0);
    await expect(page).toHaveTitle('Vulnfleet');
  });
});
