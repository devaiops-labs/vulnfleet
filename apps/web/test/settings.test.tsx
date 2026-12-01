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
  it('shows only counted severities and says what is counted', async () => {
    mockApi({
      ...dashboardRoutes,
      '/api/v1/settings/vulnerabilities': settings(['CRITICAL', 'HIGH'], 2),
    });
    renderRoute('/');
    expect(await screen.findByTestId('counting-note')).toHaveTextContent(
      'Counting Critical and High vulnerabilities, without 2 suppressed vulnerabilities.',
    );
    const row = screen.getByRole('link', { name: 'Alpha production' }).closest('table');
    const headers = within(row as HTMLElement)
      .getAllByRole('columnheader')
      .map((cell) => cell.textContent);
    expect(headers).toContain('Critical');
    expect(headers).toContain('High');
    expect(headers).not.toContain('Medium');
    expect(screen.getByRole('link', { name: 'Change' })).toHaveAttribute(
      'href',
      '/system/settings/severities',
    );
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
      expiresAt: endOfLocalDay('2027-01-31'),
      description: 'Risk accepted',
    });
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
