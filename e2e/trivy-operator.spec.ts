import { expect, test } from '@playwright/test';
import { signInAsAlice } from './sign-in.js';
import { openSystem } from './system.js';

/** The Trivy Operator pages under the production Content-Security-Policy. */
test('the Trivy Operator pages lead from Register cluster to the installation', async ({
  page,
}) => {
  const problems: string[] = [];
  page.on('console', (message) => {
    if (message.type() === 'error') problems.push(message.text());
  });
  await signInAsAlice(page);
  problems.length = 0;
  await openSystem(page, 'Clusters');
  await page.getByRole('button', { name: 'Register cluster' }).click();
  const note = page.getByRole('note', { name: 'Before you start' });
  await expect(note).toContainText('The Trivy Operator must already be running');
  await note.getByRole('link').click();
  await expect(page.getByRole('heading', { name: 'Install the Trivy Operator' })).toBeVisible();
  await expect(page.getByLabel('values.yaml', { exact: true })).toContainText(
    'severity: HIGH,CRITICAL',
  );

  // The table of contents jumps to a heading that the sticky header does not cover.
  await page
    .getByRole('navigation', { name: 'On this page' })
    .getByRole('link', { name: 'Troubleshooting' })
    .click();
  await expect(page.getByRole('heading', { name: 'Troubleshooting' })).toBeInViewport();

  await page
    .getByRole('navigation', { name: 'Main' })
    .getByRole('list', { name: 'Trivy Operator' })
    .getByRole('link', { name: 'About' })
    .click();
  await expect(page.getByRole('img', { name: /Vulnfleet, outside the cluster/ })).toBeVisible();
  expect(problems).toEqual([]);
});
