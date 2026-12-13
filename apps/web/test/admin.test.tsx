import { fireEvent, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ALPHA, adminMe, filterOptionsBody, mockApi } from './mock-api';
import { renderRoute } from './render';

const GROUP = '00000000-0000-4000-8000-0000000000c1';
const USER = '00000000-0000-4000-8000-0000000000b0';
const now = '2026-11-29T10:00:00.000Z';

const groupDetail = {
  id: GROUP,
  name: 'payments-team',
  description: 'Payments squad',
  memberCount: 1,
  grantCount: 2,
  createdAt: now,
  updatedAt: now,
  members: [
    {
      userId: USER,
      username: 'bob',
      displayName: 'Bob Viewer',
      provider: 'oidc',
      disabled: false,
      addedAt: now,
    },
  ],
  grants: [
    {
      id: '00000000-0000-4000-8000-0000000000d1',
      clusterId: ALPHA,
      clusterName: 'alpha',
      clusterDisplayName: 'Alpha production',
      namespace: null,
      createdAt: now,
    },
    {
      id: '00000000-0000-4000-8000-0000000000d2',
      clusterId: ALPHA,
      clusterName: 'alpha',
      clusterDisplayName: 'Alpha production',
      namespace: 'payments',
      createdAt: now,
    },
  ],
};

const cluster = {
  id: ALPHA,
  name: 'alpha',
  displayName: 'Alpha production',
  apiUrl: 'https://10.0.0.1:6443',
  caCertPem: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----',
  caCertFingerprintSha256: 'AA:BB',
  caCertNotAfter: '2030-01-01T00:00:00.000Z',
  tokenUpdatedAt: now,
  syncIntervalSeconds: 900,
  enabled: true,
  syncRequestedAt: null,
  lastSyncStartedAt: now,
  lastSyncFinishedAt: now,
  lastSuccessfulSyncAt: null,
  lastSyncStatus: 'FAILED',
  lastSyncError: 'Unauthorized: the token was rejected',
  lastSyncDurationMs: 120,
  reportCount: 0,
  findingCount: 0,
  stale: true,
  createdAt: now,
  updatedAt: now,
};

const page = <T,>(items: T[]) => ({ items, page: 1, pageSize: 50, total: items.length });

describe('admin navigation', () => {
  it('shows the admin screens to platform admins only', async () => {
    mockApi({ '/api/v1/admin/groups': page([]) });
    renderRoute('/system/groups');
    const main = await screen.findByRole('navigation', { name: 'Main' });
    // System is a group of the side menu, expanded on its own pages.
    const group = await within(main).findByRole('button', { name: 'System' });
    expect(group).toHaveAttribute('aria-expanded', 'true');
    const side = within(main).getByRole('list', { name: 'System' });
    const settings = within(main).getByRole('list', { name: 'System Settings' });
    for (const name of ['Clusters', 'Users', 'Groups', 'Audit']) {
      expect(within(side).getByRole('link', { name })).toBeInTheDocument();
    }
    for (const name of ['Branding', 'Severity levels', 'Suppressions', 'Single sign on', 'Email']) {
      expect(within(settings).getByRole('link', { name })).toBeInTheDocument();
    }
    expect(within(side).getByRole('link', { name: 'Groups' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    // Closes and opens again on click.
    fireEvent.click(group);
    expect(group).toHaveAttribute('aria-expanded', 'false');
    expect(within(main).queryByRole('link', { name: 'Groups' })).not.toBeInTheDocument();
    fireEvent.click(group);
    expect(within(main).getByRole('link', { name: 'Groups' })).toBeInTheDocument();
  });

  it('keeps 0.1 addresses working', async () => {
    mockApi({ '/api/v1/admin/groups': page([]) });
    renderRoute('/admin/groups');
    expect(await screen.findByRole('heading', { name: 'Groups' })).toBeInTheDocument();
    const side = screen.getByRole('list', { name: 'System' });
    expect(within(side).getByRole('link', { name: 'Groups' })).toHaveAttribute(
      'aria-current',
      'page',
    );
  });

  it('hides them from other users', async () => {
    mockApi({ '/api/v1/auth/me': { ...adminMe, isPlatformAdmin: false } });
    renderRoute('/');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    await screen.findByTestId('current-user');
    expect(within(nav).queryByRole('button', { name: 'System' })).not.toBeInTheDocument();
  });

  it('refuses the System area to other users', async () => {
    mockApi({ '/api/v1/auth/me': { ...adminMe, isPlatformAdmin: false } });
    renderRoute('/system/clusters');
    expect(
      await screen.findByText('Only platform admins can open the System area.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('list', { name: 'System' })).not.toBeInTheDocument();
  });
});

describe('group detail', () => {
  it('shows grants (whole cluster as text) and members', async () => {
    mockApi({
      [`/api/v1/admin/groups/${GROUP}`]: groupDetail,
      '/api/v1/admin/clusters': page([cluster]),
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/admin/users': page([]),
    });
    renderRoute(`/system/groups/${GROUP}`);
    expect(await screen.findByRole('heading', { name: 'payments-team' })).toBeInTheDocument();
    expect(screen.getByText('Whole cluster')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove grant alpha/payments' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove bob' })).toBeInTheDocument();
  });

  it('posts a namespace grant, and null for the whole cluster', async () => {
    const bodies: unknown[] = [];
    mockApi({
      [`/api/v1/admin/groups/${GROUP}/grants`]: () => ({
        status: 201,
        body: groupDetail.grants[1],
      }),
      [`/api/v1/admin/groups/${GROUP}`]: groupDetail,
      '/api/v1/admin/clusters': page([cluster]),
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/admin/users': page([]),
    });
    const spy = globalThis.fetch as unknown as { mock: { calls: [string, RequestInit?][] } };
    renderRoute(`/system/groups/${GROUP}`);
    const user = userEvent.setup();
    const form = await screen.findByRole('form', { name: 'New grant' });
    await within(form).findByRole('option', { name: 'Alpha production (alpha)' });
    await user.selectOptions(within(form).getByLabelText('Cluster'), ALPHA);
    await user.click(within(form).getByRole('button', { name: 'Add grant' }));
    await user.type(within(form).getByLabelText('Namespace'), 'payments');
    await user.click(within(form).getByRole('button', { name: 'Add grant' }));
    for (const [url, init] of spy.mock.calls) {
      if (url.endsWith('/grants') && init?.method === 'POST')
        bodies.push(JSON.parse(init.body as string));
    }
    expect(bodies).toEqual([
      { clusterId: ALPHA, namespace: null },
      { clusterId: ALPHA, namespace: 'payments' },
    ]);
  });

  it('asks for confirmation before deleting the group', async () => {
    mockApi({
      [`/api/v1/admin/groups/${GROUP}`]: groupDetail,
      '/api/v1/admin/clusters': page([cluster]),
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/admin/users': page([]),
    });
    renderRoute(`/system/groups/${GROUP}`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Delete group' }));
    expect(screen.getByRole('button', { name: 'Delete group and its grants' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.getByRole('button', { name: 'Delete group' })).toBeInTheDocument();
  });
});

describe('cluster administration', () => {
  it('shows the last error and sync state as text, never the token', async () => {
    mockApi({
      [`/api/v1/admin/clusters/${ALPHA}/sync-runs`]: page([]),
      [`/api/v1/admin/clusters/${ALPHA}`]: cluster,
    });
    renderRoute(`/system/clusters/${ALPHA}`);
    expect(await screen.findByRole('heading', { name: 'Alpha production' })).toBeInTheDocument();
    expect(screen.getByText(/Unauthorized: the token was rejected/)).toBeInTheDocument();
    expect(screen.getAllByText('Failed').length).toBeGreaterThan(0);
    expect(screen.getByLabelText('New token')).toHaveValue('');
  });
});

describe('audit log', () => {
  it('renders details as text, including markup-looking values', async () => {
    mockApi({
      '/api/v1/admin/audit-events': page([
        {
          id: '7',
          occurredAt: now,
          actorUserId: null,
          actorLabel: 'admin',
          action: 'group.created',
          targetType: 'group',
          targetId: GROUP,
          details: { name: '<img src=x onerror=alert(1)>', members: ['bob'] },
          ipAddress: '10.0.0.5',
        },
      ]),
    });
    const { container } = renderRoute('/system/audit');
    expect(await screen.findByText('group.created')).toBeInTheDocument();
    expect(screen.getByText('<img src=x onerror=alert(1)>')).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByText('["bob"]')).toBeInTheDocument();
  });
});
