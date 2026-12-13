import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ALPHA, filterOptionsBody, mockApi } from './mock-api';
import { renderRoute } from './render';

const now = '2026-12-08T10:00:00.000Z';
type FetchSpy = { mock: { calls: [RequestInfo | URL, RequestInit?][] } };
const fetchSpy = () => globalThis.fetch as unknown as FetchSpy;
const bodyOf = (spy: FetchSpy, method: string, path: string) => {
  const call = spy.mock.calls.find(
    ([input, init]) =>
      init?.method === method &&
      (typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).includes(
        path,
      ),
  );
  return call ? (JSON.parse(call[1]?.body as string) as Record<string, unknown>) : undefined;
};

const settings = {
  severities: ['CRITICAL', 'HIGH'],
  activeSuppressions: 0,
  namespaceExclusions: 0,
  updatedAt: now,
};

describe('namespace exclusions', () => {
  const exclusion = {
    id: '00000000-0000-4000-8000-0000000000f1',
    clusterId: null,
    clusterName: null,
    namespace: 'kube-system',
    description: 'Platform components',
    createdAt: now,
    createdBy: 'admin',
    updatedAt: now,
  };

  it('are listed on their own tab of the Suppressions page', async () => {
    mockApi({
      '/api/v1/admin/suppressions': { items: [] },
      '/api/v1/admin/namespace-exclusions': {
        items: [
          exclusion,
          {
            ...exclusion,
            id: '00000000-0000-4000-8000-0000000000f2',
            clusterId: ALPHA,
            clusterName: 'alpha',
            namespace: 'payments',
            description: null,
          },
        ],
      },
      '/api/v1/filter-options': filterOptionsBody,
    });
    renderRoute('/system/settings/suppressions');
    await userEvent.click(await screen.findByRole('tab', { name: 'Namespaces' }));
    const table = await screen.findByRole('table');
    expect(within(table).getByText('kube-system')).toBeInTheDocument();
    expect(within(table).getByText('Every cluster')).toBeInTheDocument();
    expect(within(table).getByText('alpha')).toBeInTheDocument();
    expect(within(table).getByText('No description')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Namespaces' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
  });

  it('can exclude a namespace in one cluster', async () => {
    mockApi({
      '/api/v1/admin/namespace-exclusions': { items: [] },
      '/api/v1/filter-options': filterOptionsBody,
    });
    renderRoute('/system/settings/suppressions?tab=namespaces');
    await userEvent.click(await screen.findByRole('button', { name: 'Exclude a namespace' }));
    const form = screen.getByRole('form', { name: 'Exclude a namespace' });
    await userEvent.selectOptions(within(form).getByLabelText('Cluster'), ALPHA);
    await userEvent.type(within(form).getByLabelText('Namespace'), 'payments');
    await userEvent.type(within(form).getByLabelText('Description (optional)'), 'Test only');
    await userEvent.click(within(form).getByRole('button', { name: 'Exclude' }));
    const spy = fetchSpy();
    await waitFor(() => {
      expect(bodyOf(spy, 'POST', '/namespace-exclusions')).toEqual({
        clusterId: ALPHA,
        namespace: 'payments',
        description: 'Test only',
      });
    });
  });

  it('are no longer spelled out under the overview title', async () => {
    mockApi({
      '/api/v1/settings/vulnerabilities': { ...settings, namespaceExclusions: 2 },
      '/api/v1/overview': (await import('./mock-api')).overviewBody,
      '/api/v1/trends': (await import('./mock-api')).emptyTrend,
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/images': { items: [], page: 1, pageSize: 5, total: 0 },
    });
    renderRoute('/');
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Vulnerabilities' }),
    ).toBeInTheDocument();
    expect(screen.queryByTestId('counting-note')).not.toBeInTheDocument();
    expect(screen.queryByText(/excluded namespaces/)).not.toBeInTheDocument();
  });
});

describe('email settings', () => {
  const limits = { maxRows: 20000, maxAttachmentBytes: 10485760, perUserPerHour: 20 };

  it('save the SMTP settings without showing the stored password', async () => {
    mockApi({
      '/api/v1/admin/settings/email': {
        settings: {
          enabled: false,
          host: 'smtp.example.com',
          port: 587,
          security: 'STARTTLS',
          username: 'mailer',
          passwordSet: true,
          fromAddress: 'vulnfleet@example.com',
          fromName: null,
          allowedDomains: ['example.com'],
          updatedAt: now,
        },
        limits,
      },
    });
    renderRoute('/system/settings/email');
    const form = await screen.findByRole('form', { name: 'Email' });
    expect(within(form).getByLabelText('Password')).toHaveValue('');
    expect(within(form).getByLabelText('Password')).toHaveAttribute(
      'placeholder',
      '•••••••• (stored)',
    );
    await userEvent.click(within(form).getByLabelText(/Enable email/));
    await userEvent.click(within(form).getByRole('button', { name: 'Save' }));
    const spy = fetchSpy();
    await waitFor(() => {
      expect(bodyOf(spy, 'PUT', '/admin/settings/email')).toEqual({
        enabled: true,
        host: 'smtp.example.com',
        port: 587,
        security: 'STARTTLS',
        username: 'mailer',
        fromAddress: 'vulnfleet@example.com',
        fromName: null,
        allowedDomains: ['example.com'],
      });
    });
  });

  it('send a test message with the values in the form', async () => {
    mockApi({
      '/api/v1/admin/settings/email/test': { ok: false, message: '535 Authentication failed' },
      '/api/v1/admin/settings/email': { settings: null, limits },
    });
    renderRoute('/system/settings/email');
    const form = await screen.findByRole('form', { name: 'Email' });
    await userEvent.type(within(form).getByLabelText(/^Server/), 'smtp.example.com');
    await userEvent.click(within(form).getByLabelText(/^TLS/));
    expect(within(form).getByLabelText('Port')).toHaveValue(465);
    await userEvent.type(within(form).getByLabelText(/User name/), 'mailer');
    await userEvent.type(within(form).getByLabelText('Password'), 'p4ss');
    await userEvent.type(within(form).getByLabelText('From address'), 'vf@example.com');
    await userEvent.type(within(form).getByLabelText('Send a test message to'), 'me@example.com');
    await userEvent.click(within(form).getByRole('button', { name: 'Send test message' }));
    expect(await screen.findByRole('status', { name: 'Test result' })).toHaveTextContent(
      '535 Authentication failed',
    );
    expect(bodyOf(fetchSpy(), 'POST', '/email/test')).toMatchObject({
      to: 'me@example.com',
      settings: { host: 'smtp.example.com', port: 465, security: 'TLS', password: 'p4ss' },
    });
  });

  it('is in the System group of the side menu', async () => {
    mockApi({ '/api/v1/admin/settings/email': { settings: null, limits } });
    renderRoute('/system/settings/email');
    expect(await screen.findByRole('link', { name: 'Email' })).toHaveAttribute(
      'href',
      '/system/settings/email',
    );
  });
});

describe('emailing a findings report', () => {
  const routes = {
    '/api/v1/findings': { items: [], page: 1, pageSize: 50, total: 0 },
    '/api/v1/filter-options': filterOptionsBody,
    '/api/v1/settings/vulnerabilities': settings,
  };

  it('is not offered when email is not configured', async () => {
    mockApi({ ...routes, '/api/v1/settings/email': { enabled: false, allowedDomains: [] } });
    renderRoute(`/findings?clusterId=${ALPHA}&namespace=payments`);
    await screen.findByText('No findings match these filters.');
    expect(screen.queryByRole('button', { name: 'Email report' })).not.toBeInTheDocument();
  });

  it('needs a cluster and a namespace', async () => {
    mockApi({ ...routes, '/api/v1/settings/email': { enabled: true, allowedDomains: [] } });
    renderRoute(`/findings?clusterId=${ALPHA}`);
    expect(await screen.findByRole('button', { name: 'Email report' })).toBeDisabled();
  });

  it('sends the filters in use to the address typed', async () => {
    mockApi({
      ...routes,
      '/api/v1/settings/email': { enabled: true, allowedDomains: ['example.com'] },
      '/api/v1/findings/email': { to: 'team@example.com', rows: 12, attachmentBytes: 3000 },
    });
    renderRoute(`/findings?clusterId=${ALPHA}&namespace=payments&severity=CRITICAL&fixable=true`);
    await userEvent.click(await screen.findByRole('button', { name: 'Email report' }));
    const form = screen.getByRole('form', { name: 'Email this report' });
    expect(within(form).getByText('One address at example.com.')).toBeInTheDocument();
    await userEvent.type(within(form).getByLabelText('To'), 'team@example.com');
    await userEvent.click(within(form).getByRole('button', { name: 'Send' }));
    expect(await screen.findByText('Sent to team@example.com: 12 findings.')).toBeInTheDocument();
    expect(bodyOf(fetchSpy(), 'POST', '/findings/email')).toEqual({
      clusterId: ALPHA,
      namespace: 'payments',
      severity: 'CRITICAL',
      fixable: 'true',
      to: 'team@example.com',
      note: null,
    });
  });
});

describe('findings report as PDF', () => {
  const routes = {
    '/api/v1/findings': { items: [], page: 1, pageSize: 50, total: 0 },
    '/api/v1/filter-options': filterOptionsBody,
    '/api/v1/settings/vulnerabilities': settings,
    // Email is off: the PDF does not need it.
    '/api/v1/settings/email': { enabled: false, allowedDomains: [] },
  };

  it('needs a cluster and a namespace', async () => {
    mockApi(routes);
    renderRoute(`/findings?clusterId=${ALPHA}`);
    const pdf = await screen.findByRole('link', { name: /Export PDF/ });
    expect(pdf).toHaveAttribute('aria-disabled', 'true');
    expect(pdf).not.toHaveAttribute('href');
    expect(pdf).toHaveAttribute(
      'title',
      'Select a cluster and a namespace to export this report as PDF',
    );
  });

  it('downloads the report with the filters in use', async () => {
    mockApi(routes);
    renderRoute(`/findings?clusterId=${ALPHA}&namespace=payments&severity=CRITICAL&fixable=true`);
    expect(await screen.findByRole('link', { name: /Export PDF/ })).toHaveAttribute(
      'href',
      `/api/v1/findings/report.pdf?clusterId=${ALPHA}&namespace=payments&severity=CRITICAL&fixable=true`,
    );
  });
});
