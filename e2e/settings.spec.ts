import { expect, test } from '@playwright/test';
import { signInAsAlice } from './sign-in.js';
import { openSystem } from './system.js';

/**
 * Vulnerability settings against the compose environment, as alice (promoted to platform
 * admin by e2e/global-setup.ts):
 * severity levels and suppressions are saved, listed, audited, and described on the
 * overview. Their effect on the numbers is covered by the api integration tests.
 */
test.describe('vulnerability settings', () => {
  test('an admin changes the counted severities and suppresses a CVE', async ({ page }) => {
    await signInAsAlice(page);

    await openSystem(page, 'Severity levels');
    const form = page.getByRole('form', { name: 'Severity levels' });
    await expect(form.getByRole('checkbox', { name: /Critical/ })).toBeChecked();
    await expect(form.getByRole('checkbox', { name: /High/ })).toBeChecked();
    await expect(form.getByRole('checkbox', { name: /Medium/ })).not.toBeChecked();
    await form.getByRole('checkbox', { name: /Medium/ }).check();
    await form.getByRole('button', { name: 'Save' }).click();
    await expect(form.getByRole('button', { name: 'Save' })).toBeDisabled();

    const id = `CVE-2099-${String(Date.now()).slice(-6)}`;
    await openSystem(page, 'Suppressions');
    await page.getByRole('button', { name: 'New suppression' }).click();
    const create = page.getByRole('form', { name: 'New suppression' });
    await create.getByLabel('Vulnerability').fill(id);
    await create.getByLabel('Description (optional)').fill('e2e: risk accepted');
    await create.getByRole('button', { name: 'Suppress' }).click();
    const row = page.getByRole('row').filter({ hasText: id });
    await expect(row).toContainText('Active');
    await expect(row).toContainText('e2e: risk accepted');

    // The same CVE, once more, only for one package of one namespace.
    await page.getByRole('button', { name: 'New suppression' }).click();
    await create.getByLabel('Vulnerability').fill(id);
    await create.getByLabel('Namespace').fill('payments');
    await create.getByLabel('Package').fill('openssl');
    await create.getByRole('button', { name: 'Suppress' }).click();
    await expect(row).toHaveCount(2);
    await expect(
      page.getByRole('button', { name: `Edit ${id} in namespace payments, package openssl` }),
    ).toBeVisible();

    const nav = page.getByRole('navigation', { name: 'Main' });
    await nav.getByRole('button', { name: 'Overview' }).click();
    await nav
      .getByRole('list', { name: 'Overview' })
      .getByRole('link', { name: 'Vulnerabilities' })
      .click();
    // The overview counts the severities chosen above: Medium is now in its ledger.
    await expect(page.getByTestId('severity-ledger')).toContainText('Medium');

    await openSystem(page, 'Audit');
    await page.getByLabel('Action').selectOption({ label: 'Suppressions' });
    await expect(page.getByRole('row').filter({ hasText: id })).toHaveCount(2);

    // Back to the defaults for the other specs; the suppression expires on its own.
    await openSystem(page, 'Severity levels');
    await page.getByRole('button', { name: 'Use defaults' }).click();
    await page.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByRole('button', { name: 'Save' })).toBeDisabled();
  });
});
