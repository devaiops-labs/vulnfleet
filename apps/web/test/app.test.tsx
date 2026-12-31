import { fireEvent, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { BRAND } from '@vulnfleet/shared';
import { ALPHA, emptyTrend, filterOptionsBody, mockApi, overviewBody, readyBody } from './mock-api';
import { renderRoute } from './render';

const baseRoutes = {
  '/health/ready': readyBody('up'),
  '/api/v1/overview': overviewBody,
  '/api/v1/trends': emptyTrend,
  '/api/v1/filter-options': filterOptionsBody,
  '/api/v1/images': { items: [], page: 1, pageSize: 5, total: 0 },
};

describe('application shell', () => {
  it('shows the product name, tagline, and main navigation', async () => {
    mockApi(baseRoutes);
    renderRoute('/');
    expect(await screen.findByRole('link', { name: `${BRAND.name} home` })).toBeInTheDocument();
    expect(screen.getByTestId('tagline')).toHaveTextContent(BRAND.tagline);
    // Side menu: groups that expand in place. Overview, the group of this page, is open.
    const nav = screen.getByRole('navigation', { name: 'Main' });
    expect(within(nav).getByRole('button', { name: 'Overview' })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    const overviews = within(nav).getByRole('list', { name: 'Overview' });
    expect(within(overviews).getByRole('link', { name: 'Vulnerabilities' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    // SBOM is off in this mock: no SBOM overview.
    expect(within(overviews).queryByRole('link', { name: 'SBOM' })).not.toBeInTheDocument();
    const group = within(nav).getByRole('button', { name: 'Vulnerabilities' });
    expect(group).toHaveAttribute('aria-expanded', 'false');
    expect(within(nav).queryByRole('link', { name: 'Findings' })).not.toBeInTheDocument();
    fireEvent.click(group);
    expect(group).toHaveAttribute('aria-expanded', 'true');
    const list = within(nav).getByRole('list', { name: 'Vulnerabilities' });
    for (const name of ['Findings', 'Vulnerabilities', 'Images']) {
      expect(within(list).getByRole('link', { name })).toBeInTheDocument();
    }
    expect(screen.getByText(/not affiliated with Aqua Security/)).toBeInTheDocument();
  });

  it('collapses the side menu to icons with the arrow, and remembers it', async () => {
    window.localStorage.removeItem('vulnfleet.sideMenu');
    mockApi(baseRoutes);
    renderRoute('/');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    expect(within(nav).getByRole('list', { name: 'Overview' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Collapse menu' }));
    expect(window.localStorage.getItem('vulnfleet.sideMenu')).toBe('collapsed');
    expect(within(nav).queryByRole('list', { name: 'Overview' })).not.toBeInTheDocument();
    // Icons only: each group keeps its name for screen readers and as a tooltip.
    const group = within(nav).getByRole('button', { name: 'Vulnerabilities' });
    expect(group).toHaveAttribute('title', 'Vulnerabilities');
    // A group click expands the menu with that group open.
    fireEvent.click(group);
    expect(window.localStorage.getItem('vulnfleet.sideMenu')).toBe('expanded');
    expect(within(nav).getByRole('list', { name: 'Vulnerabilities' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Collapse menu' })).toBeInTheDocument();
  });

  it('no longer shows the system status card on the overview', async () => {
    mockApi(baseRoutes);
    renderRoute('/');
    expect(await screen.findByTestId('exposure-value')).toBeInTheDocument();
    expect(screen.queryByText('System status')).not.toBeInTheDocument();
    expect(screen.queryByTestId('readiness')).not.toBeInTheDocument();
  });

  it('shows an error state when the API is unreachable', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('Failed to fetch'));
    renderRoute('/');
    expect((await screen.findAllByRole('alert')).length).toBeGreaterThan(0);
  });

  it('renders a not-found page for unknown routes', async () => {
    mockApi(baseRoutes);
    renderRoute('/nowhere');
    expect(await screen.findByRole('heading', { name: 'Page not found' })).toBeInTheDocument();
  });
});

describe('overview', () => {
  it('shows totals, the severity breakdown, and clusters with freshness as text', async () => {
    mockApi(baseRoutes);
    renderRoute('/');
    expect(await screen.findByTestId('exposure-value')).toHaveTextContent('12');
    expect(
      screen.getByRole('img', {
        name: /Critical 3 \(25%\), High 4 \(33%\), Medium 3 \(25%\), Low 1 \(8%\), Unknown 1 \(8%\)/,
      }),
    ).toBeInTheDocument();
    const row = screen.getByRole('link', { name: 'Alpha production' }).closest('tr');
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText('Stale')).toBeInTheDocument();
    expect(
      within(row as HTMLElement).getByText(/Never synced · last sync failed/),
    ).toBeInTheDocument();
    expect((await screen.findAllByText(/No history yet/)).length).toBeGreaterThan(0);
    expect(screen.getByRole('link', { name: /payments · alpha/ })).toHaveAttribute(
      'href',
      `/findings?clusterId=${ALPHA}&namespace=payments`,
    );
  });

  it('narrows the overview to one cluster from a picker kept in the URL', async () => {
    const BRAVO = '00000000-0000-4000-8000-0000000000b2';
    const calls = mockApi({
      ...baseRoutes,
      '/api/v1/filter-options': {
        ...filterOptionsBody,
        clusters: [
          ...filterOptionsBody.clusters,
          { id: BRAVO, name: 'bravo', displayName: 'Bravo staging' },
        ],
      },
    });
    renderRoute('/');
    const user = userEvent.setup();
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Vulnerabilities' }),
    ).toBeInTheDocument();
    const picker = await screen.findByLabelText('Cluster');
    expect(within(picker).getByRole('option', { name: 'All clusters' })).toBeInTheDocument();
    await user.selectOptions(picker, BRAVO);
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Vulnerabilities: Bravo staging' }),
    ).toBeInTheDocument();
    const requested = (path: string) =>
      calls.some((url) => url.pathname === path && url.searchParams.get('clusterId') === BRAVO);
    expect(requested('/api/v1/overview')).toBe(true);
    expect(requested('/api/v1/trends')).toBe(true);
    expect(requested('/api/v1/images')).toBe(true);
    await user.selectOptions(picker, '');
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Vulnerabilities' }),
    ).toBeInTheDocument();
  });

  it('opens the overview of the cluster in the URL', async () => {
    const calls = mockApi(baseRoutes);
    renderRoute(`/?clusterId=${ALPHA}`);
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Vulnerabilities: Alpha production' }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText('Cluster')).toHaveValue(ALPHA);
    expect(
      calls.some(
        (url) => url.pathname === '/api/v1/overview' && url.searchParams.get('clusterId') === ALPHA,
      ),
    ).toBe(true);
  });

  it('explains an empty scope instead of showing zeros', async () => {
    mockApi({
      ...baseRoutes,
      '/api/v1/overview': { ...overviewBody, clusters: [], reports: 0, images: 0 },
    });
    renderRoute('/');
    expect(await screen.findByText(/No clusters in your scope yet/)).toBeInTheDocument();
  });
});

describe('findings', () => {
  const finding = {
    id: '1',
    clusterId: ALPHA,
    clusterName: 'alpha',
    namespace: 'payments',
    resourceKind: 'ReplicaSet',
    resourceName: 'payments-api-7d9f8b6c5',
    containerName: 'api',
    imageId: '00000000-0000-4000-8000-0000000000aa',
    image: 'registry.example.com/acme/payments-api:1.4.2',
    vulnerabilityId: 'CVE-2099-0001',
    title: '<script>alert(1)</script>',
    severity: 'CRITICAL',
    score: 9.8,
    packageName: 'libexample',
    packageEcosystem: 'deb',
    packagePurl: 'pkg:deb/debian/libexample@1.0.0',
    installedVersion: '1.0.0',
    fixedVersion: '1.0.1',
    hasFix: true,
    target: null,
    primaryLink: null,
    publishedAt: null,
    lastModifiedAt: null,
    os: 'debian 13.2',
    scannedAt: '2026-11-28T21:37:50.000Z',
  };

  it('shows the installed version and the fixed version, or that there is no fix', async () => {
    mockApi({
      ...baseRoutes,
      '/api/v1/findings': {
        items: [
          finding,
          {
            ...finding,
            id: '2',
            vulnerabilityId: 'CVE-2099-0002',
            fixedVersion: null,
            hasFix: false,
          },
        ],
        page: 1,
        pageSize: 50,
        total: 2,
      },
    });
    renderRoute('/findings');
    const fixed = (await screen.findByText('CVE-2099-0001')).closest('tr');
    const unfixed = screen.getByText('CVE-2099-0002').closest('tr');
    if (!fixed || !unfixed) throw new Error('rows not found');
    expect(within(fixed).getByRole('cell', { name: '1.0.0' })).toBeInTheDocument();
    expect(fixed).toHaveTextContent('Fixed in 1.0.1');
    expect(within(fixed).getByText('deb')).toBeInTheDocument();
    expect(within(unfixed).getByText('No fix yet')).toBeInTheDocument();
  });

  it('sends URL filters to the API and keeps them in the export link', async () => {
    const calls = mockApi({
      ...baseRoutes,
      '/api/v1/findings': { items: [finding], page: 1, pageSize: 50, total: 1 },
    });
    renderRoute(
      `/findings?clusterId=${ALPHA}&namespace=payments&severity=CRITICAL,HIGH&fixable=true`,
    );
    expect(await screen.findByText('CVE-2099-0001')).toBeInTheDocument();
    // Untrusted text is rendered as text, never as markup.
    expect(screen.getByText('<script>alert(1)</script>')).toBeInTheDocument();
    const request = calls.find((url) => url.pathname === '/api/v1/findings');
    expect(request?.searchParams.get('severity')).toBe('CRITICAL,HIGH');
    expect(request?.searchParams.get('namespace')).toBe('payments');
    const exportLink = screen.getByRole('link', { name: /Export CSV/ });
    expect(exportLink.getAttribute('href')).toMatch(/^\/api\/v1\/findings\/export\.csv\?/);
    expect(exportLink.getAttribute('href')).toContain('fixable=true');
    expect(screen.getByRole('button', { name: /Critical/, pressed: true })).toBeInTheDocument();
  });

  const IMAGE = '00000000-0000-4000-8000-0000000000bb';
  const image = {
    id: IMAGE,
    reference: '123456789012.dkr.ecr.us-east-1.amazonaws.com/example/keycloak:26.8.2',
    registry: '123456789012.dkr.ecr.us-east-1.amazonaws.com',
    repository: 'example/keycloak',
    tag: '26.8.2',
    digest: 'sha256:9a535ae7a4286e5e0f2aa4cbf1a8abdab2cffdef8281506bf3cf9573a661739a',
    os: 'redhat 9.9',
    osEosl: false,
    scanner: 'Trivy 0.69.3',
    scannedAt: '2026-11-28T21:37:50.000Z',
    workloads: 1,
    clusters: 1,
    totals: {
      occurrences: 6,
      uniqueVulnerabilities: 6,
      fixable: 6,
      bySeverity: { CRITICAL: 1, HIGH: 5, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
    },
  };

  it('says which image the findings are filtered to, and clears that filter', async () => {
    const calls = mockApi({
      ...baseRoutes,
      '/api/v1/images/': image,
      '/api/v1/findings': { items: [finding], page: 1, pageSize: 50, total: 1 },
    });
    renderRoute(`/findings?imageId=${IMAGE}`);
    const context = await screen.findByRole('region', { name: 'Image filter' });
    expect(context).toHaveTextContent('Showing findings for image');
    expect(context).toHaveTextContent(image.reference);
    expect(context).toHaveTextContent('sha256:9a535ae7a428…');
    expect(context).toHaveTextContent('redhat 9.9');
    expect(within(context).getByRole('img', { name: /Critical 1, High 5/ })).toBeInTheDocument();
    expect(
      calls.find((url) => url.pathname === '/api/v1/findings')?.searchParams.get('imageId'),
    ).toBe(IMAGE);

    await userEvent.click(within(context).getByRole('button', { name: 'Clear image filter' }));
    await vi.waitFor(() => {
      expect(screen.queryByRole('region', { name: 'Image filter' })).not.toBeInTheDocument();
    });
    const last = calls.filter((url) => url.pathname === '/api/v1/findings').at(-1);
    expect(last?.searchParams.has('imageId')).toBe(false);
  });

  it('explains an image that is missing or out of scope instead of an empty list', async () => {
    mockApi({
      ...baseRoutes,
      '/api/v1/images/': () => ({
        status: 404,
        body: { type: 'about:blank', title: 'Not Found', status: 404, detail: 'Image not found' },
      }),
      '/api/v1/findings': { items: [], page: 1, pageSize: 50, total: 0 },
    });
    renderRoute(`/findings?imageId=${IMAGE}`);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'This image does not exist or is not in the clusters and namespaces you can see.',
    );
    expect(screen.queryByText('No findings match these filters.')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Clear image filter' })).toBeInTheDocument();
  });

  it('shows a removable chip for a vulnerability filter from a link', async () => {
    mockApi({
      ...baseRoutes,
      '/api/v1/findings': { items: [finding], page: 1, pageSize: 50, total: 1 },
    });
    renderRoute('/findings?vulnerabilityId=CVE-2099-0001&namespace=payments');
    const chip = await screen.findByRole('group', { name: 'Vulnerability filter' });
    expect(within(chip).getByRole('link', { name: 'CVE-2099-0001' })).toHaveAttribute(
      'href',
      '/vulnerabilities/CVE-2099-0001',
    );
    await userEvent.click(
      within(chip).getByRole('button', { name: 'Clear vulnerability filter CVE-2099-0001' }),
    );
    await vi.waitFor(() => {
      expect(screen.queryByRole('group', { name: 'Vulnerability filter' })).not.toBeInTheDocument();
    });
  });

  it('updates the URL and the query when a severity filter is toggled', async () => {
    const calls = mockApi({
      ...baseRoutes,
      '/api/v1/findings': { items: [finding], page: 1, pageSize: 50, total: 1 },
    });
    renderRoute('/findings');
    await screen.findByText('CVE-2099-0001');
    await userEvent.click(screen.getByRole('button', { name: /High/, pressed: false }));
    await vi.waitFor(() => {
      expect(
        calls.some(
          (url) =>
            url.pathname === '/api/v1/findings' && url.searchParams.get('severity') === 'HIGH',
        ),
      ).toBe(true);
    });
  });
});

describe('vulnerability detail', () => {
  it('never renders a non-http link from a report', async () => {
    mockApi({
      ...baseRoutes,
      '/api/v1/vulnerabilities/': {
        id: 'CVE-2099-0007',
        title: 'Old library',
        severity: 'HIGH',
        score: null,
        fixable: false,
        occurrences: 1,
        clusters: 1,
        namespaces: 1,
        images: 1,
        description: null,
        primaryLink: 'javascript:alert(1)',
        publishedAt: null,
        lastModifiedAt: null,
        packages: ['oldlib'],
        packageCount: 1,
        installedVersions: ['0.9'],
        fixedVersions: [],
        affectedPackages: [
          {
            packageName: 'oldlib',
            packageEcosystem: 'npm',
            installedVersion: '0.9',
            fixedVersion: null,
            occurrences: 1,
            images: 1,
            clusters: 1,
          },
        ],
        affected: [
          {
            clusterId: ALPHA,
            clusterName: 'alpha',
            namespace: 'legacy',
            occurrences: 1,
            images: 1,
            fixable: false,
          },
        ],
      },
    });
    renderRoute('/vulnerabilities/CVE-2099-0007');
    expect(await screen.findByText('Old library')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /View CVE details/ })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'legacy' }).getAttribute('href')).toContain(
      'vulnerabilityId=CVE-2099-0007',
    );
  });

  it('shows the API error for a vulnerability outside the scope', async () => {
    mockApi(baseRoutes);
    renderRoute('/vulnerabilities/CVE-1900-0000');
    expect(await screen.findByRole('alert')).toHaveTextContent('Not Found');
  });
});
