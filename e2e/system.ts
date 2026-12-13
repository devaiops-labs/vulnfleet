import type { Page } from '@playwright/test';

/**
 * Opens a screen of the System area (platform admins): the System group of the side menu,
 * expanded when closed, then the item.
 */
export async function openSystem(page: Page, item: string): Promise<void> {
  const nav = page.getByRole('navigation', { name: 'Main' });
  const group = nav.getByRole('button', { name: 'System' });
  if ((await group.getAttribute('aria-expanded')) !== 'true') await group.click();
  await nav.getByRole('link', { name: item, exact: true }).click();
}
