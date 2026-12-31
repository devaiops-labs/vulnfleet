import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import {
  CHART_VERSION,
  INSTALL,
  INSTALL_OCI,
  UPGRADE,
  VALUES_YAML,
} from '@/features/trivy-operator/install';
import { adminMe, mockApi } from './mock-api';
import { renderRoute } from './render';

describe('Trivy Operator pages', () => {
  it('explains Trivy and the operator to every signed-in user', async () => {
    mockApi({ '/api/v1/auth/me': { ...adminMe, isPlatformAdmin: false } });
    renderRoute('/trivy-operator');
    expect(
      await screen.findByRole('heading', { name: /scanner behind the numbers/ }),
    ).toBeInTheDocument();
    // Each drawing has a text alternative.
    expect(screen.getAllByRole('img')).toHaveLength(3);
    for (const image of screen.getAllByRole('img')) {
      expect(image.getAttribute('aria-label')?.length).toBeGreaterThan(40);
    }
    expect(screen.getByText(/not affiliated with or endorsed by Aqua Security/)).toBeVisible();
    const nav = screen.getByRole('navigation', { name: 'Main' });
    const group = within(nav).getByRole('list', { name: 'Trivy Operator' });
    expect(within(group).getByRole('link', { name: 'About' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    await userEvent.click(within(group).getByRole('link', { name: 'Installation' }));
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Install the Trivy Operator' }),
    ).toBeInTheDocument();
    // Registering a cluster is for admins: no link that would be refused.
    expect(screen.queryByRole('link', { name: 'Go to Clusters' })).not.toBeInTheDocument();
  });

  it('documents the installation with values to copy', async () => {
    mockApi({});
    const user = userEvent.setup();
    renderRoute('/trivy-operator/install');
    const values = await screen.findByLabelText('values.yaml');
    expect(values.textContent).toBe(VALUES_YAML);
    await user.click(screen.getByRole('button', { name: 'Copy values.yaml' }));
    expect(await navigator.clipboard.readText()).toBe(VALUES_YAML);
    expect(screen.getByRole('link', { name: 'Go to Clusters' })).toHaveAttribute(
      'href',
      '/system/clusters',
    );
    // Every entry of the table of contents leads somewhere.
    for (const contents of screen.getAllByRole('navigation', { name: 'On this page' })) {
      for (const link of within(contents).getAllByRole('link')) {
        const id = link.getAttribute('href')?.slice(1) ?? '';
        expect(document.getElementById(id)).not.toBeNull();
      }
    }
  });

  it('pins one chart version everywhere and installs where the setup commands look', () => {
    for (const command of [INSTALL, INSTALL_OCI, UPGRADE]) {
      expect(command).toContain(CHART_VERSION);
      expect(command).toContain('--namespace trivy-system');
      expect(command).toContain('--values values.yaml');
    }
    expect(VALUES_YAML).not.toContain('\t');
  });
});
