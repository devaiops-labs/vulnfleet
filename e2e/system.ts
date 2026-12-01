import type { Page } from '@playwright/test';

/** Opens a screen of the System area (platform admins): main menu, then side menu. */
export async function openSystem(page: Page, item: string): Promise<void> {
  await page
    .getByRole('navigation', { name: 'Main' })
    .getByRole('link', { name: 'System' })
    .click();
  await page.getByRole('navigation', { name: 'System' }).getByRole('link', { name: item }).click();
}
