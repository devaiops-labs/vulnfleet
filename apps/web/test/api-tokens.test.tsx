import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { adminMe, mockApi } from './mock-api';
import { renderRoute } from './render';

const group = {
  id: '00000000-0000-4000-8000-0000000000f1',
  name: 'Payments',
  description: null,
  memberCount: 2,
  grantCount: 1,
  createdAt: '2026-12-01T10:00:00.000Z',
  updatedAt: '2026-12-01T10:00:00.000Z',
};
const token = {
  id: '00000000-0000-4000-8000-0000000000a1',
  name: 'grafana',
  description: 'Weekly export',
  hint: 'vfl_AbCd',
  allClusters: false,
  groups: [{ id: group.id, name: group.name }],
  active: true,
  expiresAt: '2027-06-01T10:00:00.000Z',
  lastUsedAt: null,
  createdAt: '2026-12-01T10:00:00.000Z',
  createdBy: 'admin',
};
const secret = `vfl_${'A'.repeat(43)}`;

describe('API tokens', () => {
  it('lists tokens with their access and never asks for the token itself', async () => {
    mockApi({
      '/api/v1/admin/api-tokens': {
        items: [
          token,
          {
            ...token,
            id: '00000000-0000-4000-8000-0000000000a2',
            name: 'old-pipeline',
            allClusters: true,
            groups: [],
            active: false,
          },
        ],
      },
    });
    renderRoute('/system/settings/api-tokens');
    const table = await screen.findByRole('table');
    const row = within(table).getByText('grafana').closest('tr') as HTMLElement;
    expect(within(row).getByRole('link', { name: 'Payments' })).toHaveAttribute(
      'href',
      `/system/groups/${group.id}`,
    );
    expect(row).toHaveTextContent('Never');
    const expired = within(table).getByText('old-pipeline').closest('tr') as HTMLElement;
    expect(expired).toHaveTextContent('Every cluster');
    expect(expired).toHaveTextContent('Expired');
  });

  it('creates a token for a group and shows it once', async () => {
    mockApi({
      '/api/v1/admin/api-tokens': { items: [] },
      '/api/v1/admin/groups': { items: [group], page: 1, pageSize: 50, total: 1 },
    });
    const original = globalThis.fetch;
    const posted: unknown[] = [];
    globalThis.fetch = ((input: RequestInfo, init?: RequestInit) => {
      if (init?.method !== 'POST') return original(input, init);
      posted.push(JSON.parse(init.body as string));
      return Promise.resolve(
        new Response(JSON.stringify({ ...token, token: secret }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    }) as typeof fetch;
    renderRoute('/system/settings/api-tokens');
    await userEvent.click(await screen.findByRole('button', { name: 'New token' }));
    const form = screen.getByRole('form', { name: 'New API token' });
    await userEvent.type(within(form).getByLabelText('Name'), 'grafana');
    const submit = within(form).getByRole('button', { name: 'Create token' });
    expect(submit).toBeDisabled(); // no group chosen yet
    await userEvent.click(await within(form).findByRole('checkbox', { name: 'Payments' }));
    await userEvent.click(submit);
    const shown = await screen.findByRole('region', { name: 'Token grafana' });
    expect(within(shown).getByLabelText('API token')).toHaveTextContent(secret);
    // The example must not carry the token into a shell history or a screenshot.
    expect(within(shown).getByLabelText('example request')).not.toHaveTextContent(secret);
    expect(posted).toEqual([
      expect.objectContaining({ name: 'grafana', allClusters: false, groupIds: [group.id] }),
    ]);
    await userEvent.click(within(shown).getByRole('button', { name: 'I have copied it' }));
    await waitFor(() => {
      expect(document.body).not.toHaveTextContent(secret);
    });
    globalThis.fetch = original;
  });

  it('is for platform admins only', async () => {
    mockApi({ '/api/v1/auth/me': { ...adminMe, isPlatformAdmin: false } });
    renderRoute('/system/settings/api-tokens');
    expect(
      await screen.findByText('Only platform admins can open the System area.'),
    ).toBeInTheDocument();
  });
});
