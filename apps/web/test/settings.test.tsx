import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { endOfLocalDay } from '@/routes/settings-suppressions-page';
import {
  adminMe,
  emptyTrend,
  filterOptionsBody,
  mockApi,
  overviewBody,
  readyBody,
} from './mock-api';
import { renderRoute } from './render';

const now = '2026-11-29T10:00:00.000Z';
const settings = (severities: string[], activeSuppressions = 0) => ({
  severities,
  activeSuppressions,
  updatedAt: now,
});

const suppression = {
  id: '00000000-0000-4000-8000-0000000000e1',
  vulnerabilityId: 'CVE-2099-0001',
  clusterId: null,
  clusterName: null,
  namespace: null,
  image: null,
  packageName: null,
  expiresAt: '2027-03-01T23:59:59.999Z',
  description: 'Not reachable from the network',
  active: true,
  createdAt: now,
  createdBy: 'admin',
  updatedAt: now,
};

const dashboardRoutes = {
  '/health/ready': readyBody('up'),
  '/api/v1/overview': overviewBody,
  '/api/v1/trends': emptyTrend,
  '/api/v1/filter-options': filterOptionsBody,
  '/api/v1/images': { items: [], page: 1, pageSize: 5, total: 0 },
};

describe('counted severities on the dashboard', () => {
  it('shows only counted severities', async () => {
    mockApi({
      ...dashboardRoutes,
      '/api/v1/settings/vulnerabilities': settings(['CRITICAL', 'HIGH'], 2),
    });
    renderRoute('/');
    const row = (await screen.findByRole('link', { name: 'Alpha production' })).closest('table');
    const headers = () =>
      within(row as HTMLElement)
        .getAllByRole('columnheader')
        .map((cell) => cell.textContent);
    // The settings arrive after the overview: wait until the columns follow them.
    await waitFor(() => {
      expect(headers()).not.toContain('Medium');
    });
    expect(headers()).toContain('Critical');
    expect(headers()).toContain('High');
    // The note with a "Change" link under the title is gone (0.7.0).
    expect(screen.queryByRole('link', { name: 'Change' })).not.toBeInTheDocument();
  });

  it('offers only counted severities as filters', async () => {
    mockApi({
      '/api/v1/findings': { items: [], page: 1, pageSize: 50, total: 0 },
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/settings/vulnerabilities': settings(['CRITICAL', 'HIGH', 'MEDIUM']),
    });
    renderRoute('/findings');
    const group = await screen.findByRole('group', { name: 'Severity' });
    await waitFor(() => {
      expect(within(group).queryByRole('button', { name: 'Low' })).not.toBeInTheDocument();
    });
    expect(within(group).getByRole('button', { name: 'Medium' })).toBeInTheDocument();
  });
});

describe('severity levels', () => {
  it('saves the selection, sorted, and reports clusters still applying it', async () => {
    const bodies: unknown[] = [];
    let current = { ...settings(['CRITICAL', 'HIGH']), pendingClusters: 0 };
    mockApi({
      '/api/v1/admin/settings/vulnerabilities': () => ({ body: current }),
    });
    const spy = globalThis.fetch as unknown as { mock: { calls: [RequestInfo, RequestInit?][] } };
    renderRoute('/system/settings/severities');
    const form = await screen.findByRole('form', { name: 'Severity levels' });
    const save = within(form).getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    current = { ...settings(['CRITICAL', 'HIGH', 'MEDIUM']), pendingClusters: 2 };
    await userEvent.click(within(form).getByRole('checkbox', { name: /Medium/ }));
    await userEvent.click(save);
    await waitFor(() => {
      const put = spy.mock.calls.find(([, init]) => init?.method === 'PUT');
      expect(put).toBeDefined();
      bodies.push(JSON.parse(put?.[1]?.body as string));
    });
    expect(bodies[0]).toEqual({ severities: ['CRITICAL', 'HIGH', 'MEDIUM'] });
    expect(await screen.findByText(/Applying the change to 2 clusters/)).toBeInTheDocument();
  });

  it('never saves an empty selection', async () => {
    mockApi({
      '/api/v1/admin/settings/vulnerabilities': {
        ...settings(['CRITICAL']),
        pendingClusters: 0,
      },
    });
    renderRoute('/system/settings/severities');
    const form = await screen.findByRole('form', { name: 'Severity levels' });
    await userEvent.click(within(form).getByRole('checkbox', { name: /Critical/ }));
    expect(screen.getByText('Select at least one severity.')).toBeInTheDocument();
    expect(within(form).getByRole('button', { name: 'Save' })).toBeDisabled();
  });
});

describe('suppressions', () => {
  it('lists suppressions with their expiry and status', async () => {
    mockApi({
      '/api/v1/admin/suppressions': {
        items: [
          suppression,
          {
            ...suppression,
            id: '00000000-0000-4000-8000-0000000000e2',
            vulnerabilityId: 'CVE-2099-0002',
            active: false,
          },
        ],
      },
    });
    renderRoute('/system/settings/suppressions');
    const table = await screen.findByRole('table');
    expect(within(table).getByText('CVE-2099-0001')).toBeInTheDocument();
    expect(within(table).getAllByText('Not reachable from the network')).toHaveLength(2);
    expect(within(table).getByText('Active')).toBeInTheDocument();
    expect(within(table).getByText('Expired')).toBeInTheDocument();
    // Timestamps always carry a time zone.
    expect(within(table).getAllByText(/UTC|GMT/).length).toBeGreaterThan(0);
    expect(within(table).getByRole('button', { name: 'Edit CVE-2099-0002' })).toHaveTextContent(
      'Renew',
    );
  });

  it('creates a suppression valid through the end of the chosen day', async () => {
    mockApi({
      '/api/v1/admin/suppressions': { items: [] },
    });
    const spy = globalThis.fetch as unknown as { mock: { calls: [RequestInfo, RequestInit?][] } };
    renderRoute('/system/settings/suppressions');
    await userEvent.click(await screen.findByRole('button', { name: 'New suppression' }));
    const form = screen.getByRole('form', { name: 'New suppression' });
    await userEvent.type(within(form).getByLabelText('Vulnerability'), 'CVE-2099-0007');
    const date = within(form).getByLabelText('Valid until');
    await userEvent.clear(date);
    await userEvent.type(date, '2027-01-31');
    await userEvent.type(within(form).getByLabelText('Description (optional)'), 'Risk accepted');
    await userEvent.click(within(form).getByRole('button', { name: 'Suppress' }));
    await waitFor(() => {
      expect(spy.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true);
    });
    const post = spy.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post?.[1]?.body as string)).toEqual({
      vulnerabilityId: 'CVE-2099-0007',
      clusterId: null,
      namespace: null,
      image: null,
      packageName: null,
      expiresAt: endOfLocalDay('2027-01-31'),
      description: 'Risk accepted',
    });
  });

  it('limits a suppression to a cluster, namespace, image, and package', async () => {
    const [cluster] = filterOptionsBody.clusters;
    mockApi({
      '/api/v1/admin/suppressions': { items: [] },
      '/api/v1/filter-options': filterOptionsBody,
    });
    const spy = globalThis.fetch as unknown as { mock: { calls: [RequestInfo, RequestInit?][] } };
    renderRoute('/system/settings/suppressions');
    await userEvent.click(await screen.findByRole('button', { name: 'New suppression' }));
    const form = screen.getByRole('form', { name: 'New suppression' });
    expect(within(form).getByTestId('suppression-reach')).toHaveTextContent('everywhere');
    await userEvent.type(within(form).getByLabelText('Vulnerability'), 'CVE-2099-0007');
    await within(form).findByRole('option', { name: 'Alpha production' });
    await userEvent.selectOptions(within(form).getByLabelText('Cluster'), cluster?.id ?? '');
    await userEvent.type(within(form).getByLabelText('Namespace'), 'payments');
    await userEvent.type(within(form).getByLabelText('Image'), 'registry.example.com/shop/api');
    await userEvent.type(within(form).getByLabelText('Package'), 'openssl');
    expect(within(form).getByTestId('suppression-reach')).toHaveTextContent('only where');
    await userEvent.click(within(form).getByRole('button', { name: 'Suppress' }));
    await waitFor(() => {
      expect(spy.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true);
    });
    const post = spy.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post?.[1]?.body as string)).toMatchObject({
      clusterId: cluster?.id,
      namespace: 'payments',
      image: 'registry.example.com/shop/api',
      packageName: 'openssl',
    });
  });

  it('tells apart suppressions of one vulnerability by where they apply', async () => {
    mockApi({
      '/api/v1/admin/suppressions': {
        items: [
          suppression,
          {
            ...suppression,
            id: '00000000-0000-4000-8000-0000000000e3',
            clusterId: '00000000-0000-4000-8000-0000000000c1',
            clusterName: 'Alpha production',
            packageName: 'openssl',
          },
        ],
      },
    });
    renderRoute('/system/settings/suppressions');
    const table = await screen.findByRole('table');
    expect(within(table).getByText('Everywhere')).toBeInTheDocument();
    expect(within(table).getByText('Alpha production')).toBeInTheDocument();
    expect(within(table).getByRole('button', { name: 'Edit CVE-2099-0001' })).toBeInTheDocument();
    expect(
      within(table).getByRole('button', {
        name: 'Edit CVE-2099-0001 in cluster Alpha production, package openssl',
      }),
    ).toBeInTheDocument();
    // Limited: it still counts elsewhere, so its page exists.
    expect(within(table).getAllByRole('link', { name: 'CVE-2099-0001' })).toHaveLength(1);
  });

  it('is part of the System side menu for admins only', async () => {
    mockApi({
      '/api/v1/auth/me': { ...adminMe, isPlatformAdmin: false },
      '/api/v1/admin/suppressions': { items: [] },
    });
    renderRoute('/system/settings/suppressions');
    expect(
      await screen.findByText('Only platform admins can open the System area.'),
    ).toBeInTheDocument();
  });
});
