import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ALPHA, emptyTrend, filterOptionsBody, mockApi, overviewBody, readyBody } from './mock-api';
import { renderRoute } from './render';

const IMAGE = '00000000-0000-4000-8000-0000000000e1';
const BRAVO = '00000000-0000-4000-8000-00000000000b';

const status = (enabled = true) => ({
  enabled,
  clusters: enabled
    ? [
        {
          id: ALPHA,
          name: 'alpha',
          displayName: 'Alpha production',
          status: 'AVAILABLE',
          error: null,
          syncedAt: '2026-11-28T19:00:00.000Z',
          reports: 4,
        },
        {
          id: BRAVO,
          name: 'bravo',
          displayName: 'Bravo staging',
          status: 'UNAVAILABLE',
          error: 'Listing sbomreports is forbidden: apply the current vulnfleet-reader RBAC',
          syncedAt: null,
          reports: 0,
        },
      ]
    : [],
});

const sbomOverview = {
  totals: {
    images: 3,
    workloads: 5,
    clusters: 2,
    components: 12,
    uniqueComponents: 11,
    licenses: 5,
  },
  byType: [
    { type: 'library', components: 9 },
    { type: 'operating-system', components: 2 },
    { type: 'firmware', components: 1 },
  ],
  byEcosystem: [
    { ecosystem: 'maven', components: 5 },
    { ecosystem: 'apk', components: 4 },
  ],
  largestImages: [
    {
      id: IMAGE,
      reference: 'registry.example.com/acme/payments-api:1.4.2',
      components: 7,
      workloads: 2,
    },
  ],
  byLicense: [
    { license: 'Apache-2.0', components: 4 },
    { license: 'MIT', components: 2 },
  ],
  withoutLicense: 3,
  topComponents: [
    { name: 'libsample', group: null, ecosystems: ['apk', 'deb'], images: 2, versions: 1 },
  ],
};

const component = (overrides: Record<string, unknown> = {}) => ({
  id: '1',
  name: 'libexample',
  group: null,
  version: '1.0.0',
  type: 'library',
  ecosystem: 'apk',
  purl: 'pkg:apk/alpine/libexample@1.0.0',
  licenses: ['MIT'],
  imageId: IMAGE,
  image: 'registry.example.com/acme/payments-api:1.4.2',
  digest: `sha256:${'1'.repeat(64)}`,
  workloads: 2,
  clusters: 1,
  vulnerabilities: 1,
  ...overrides,
});

const componentList = {
  items: [
    component(),
    component({
      id: '2',
      name: 'jackson-core',
      group: 'org.example',
      ecosystem: 'maven',
      vulnerabilities: 0,
      licenses: [],
    }),
  ],
  page: 1,
  pageSize: 50,
  total: 2,
};

const sbomImage = {
  id: IMAGE,
  reference: 'registry.example.com/acme/payments-api:1.4.2',
  registry: 'registry.example.com',
  repository: 'acme/payments-api',
  tag: '1.4.2',
  digest: `sha256:${'1'.repeat(64)}`,
  os: 'alpine 3.20.1',
  components: 7,
  dependencies: 2,
  licenses: 4,
  workloads: 2,
  clusters: 1,
  specVersion: '1.5',
  scanner: 'Trivy 0.69.3',
  bomBytes: 312_000,
  scannedAt: '2026-11-28T19:00:00.000Z',
};

const baseRoutes = (enabled = true) => ({
  '/health/ready': readyBody('up'),
  '/api/v1/overview': overviewBody,
  '/api/v1/trends': emptyTrend,
  '/api/v1/filter-options': filterOptionsBody,
  '/api/v1/images': { items: [], page: 1, pageSize: 5, total: 0 },
  '/api/v1/sbom/status': status(enabled),
  '/api/v1/sbom/overview': sbomOverview,
  '/api/v1/sbom/components': componentList,
  '/api/v1/sbom/images': { items: [sbomImage], page: 1, pageSize: 50, total: 1 },
});

describe('SBOM area', () => {
  it('opens the SBOM overview from the Overview group and SBOM pages from the SBOM group', async () => {
    mockApi(baseRoutes());
    const user = userEvent.setup();
    renderRoute('/');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    const overviews = within(nav).getByRole('list', { name: 'Overview' });
    await user.click(await within(overviews).findByRole('link', { name: 'SBOM' }));
    expect(await screen.findByRole('heading', { name: 'SBOM overview' })).toBeInTheDocument();
    expect(within(overviews).getByRole('link', { name: 'SBOM' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    // The SBOM group has the other SBOM pages only, and opens on click.
    const group = within(nav).getByRole('button', { name: 'SBOM' });
    expect(group).toHaveAttribute('aria-expanded', 'false');
    await user.click(group);
    const list = within(nav).getByRole('list', { name: 'SBOM' });
    for (const name of ['Components', 'Images']) {
      expect(within(list).getByRole('link', { name })).toBeInTheDocument();
    }
    expect(within(list).queryByRole('link', { name: 'Overview' })).not.toBeInTheDocument();
    // Groups expand independently: Vulnerabilities stays closed until clicked.
    expect(within(nav).getByRole('button', { name: 'Vulnerabilities' })).toHaveAttribute(
      'aria-expanded',
      'false',
    );
  });

  it('marks the current SBOM page in the side menu', async () => {
    mockApi(baseRoutes());
    renderRoute('/sbom/images');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    const list = await within(nav).findByRole('list', { name: 'SBOM' });
    expect(within(list).getByRole('link', { name: 'Images' })).toHaveAttribute(
      'aria-current',
      'page',
    );
  });

  it('hides the SBOM group when SBOM is disabled', async () => {
    mockApi(baseRoutes(false));
    renderRoute('/');
    expect(await screen.findByTestId('exposure-value')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'SBOM' })).not.toBeInTheDocument();
    const overviews = screen.getByRole('list', { name: 'Overview' });
    expect(within(overviews).queryByRole('link', { name: 'SBOM' })).not.toBeInTheDocument();
  });

  it('shows the overview with totals, bars, and the clusters without SBOM', async () => {
    mockApi(baseRoutes());
    renderRoute('/sbom');
    const totals = await screen.findByTestId('sbom-totals');
    expect(within(totals).getByText('12')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Apache-2.0' })).toHaveAttribute(
      'href',
      '/sbom/components?license=Apache-2.0',
    );
    expect(screen.getByRole('link', { name: 'No license' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'libsample' })).toHaveAttribute(
      'href',
      '/sbom/components?q=libsample',
    );
    expect(await screen.findByText(/SBOM unavailable/)).toBeInTheDocument();
    expect(
      screen.getByText(/forbidden: apply the current vulnfleet-reader RBAC/),
    ).toBeInTheDocument();
    // Counters, coverage meter, type composition with legend, ecosystems, largest images.
    expect(within(totals).getByText('75.0%')).toBeInTheDocument();
    expect(screen.getByRole('meter', { name: 'Components with a license' })).toHaveAttribute(
      'aria-valuenow',
      '9',
    );
    const legend = screen.getByRole('list', { name: 'Components by type legend' });
    expect(within(legend).getByRole('link', { name: 'library' })).toHaveAttribute(
      'href',
      '/sbom/components?type=library',
    );
    // Unknown types are summed as Other.
    expect(within(legend).getByText('Other')).toBeInTheDocument();
    expect(within(legend).getByText('9 · 75.0%')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'maven' })).toHaveAttribute(
      'href',
      '/sbom/components?ecosystem=maven',
    );
    expect(
      screen.getByRole('link', { name: 'registry.example.com/acme/payments-api:1.4.2' }),
    ).toHaveAttribute('href', `/images/${IMAGE}?tab=sbom`);
  });

  it('exports the complete SBOM of the selected namespace as PDF', async () => {
    mockApi(baseRoutes());
    renderRoute(`/sbom?clusterId=${ALPHA}&namespace=payments`);
    const link = await screen.findByRole('link', { name: /Export PDF/ });
    expect(link).not.toHaveAttribute('aria-disabled');
    expect(link).toHaveAttribute(
      'href',
      `/api/v1/sbom/report.pdf?clusterId=${ALPHA}&namespace=payments`,
    );
  });

  it('keeps the SBOM PDF disabled until a cluster and a namespace are selected', async () => {
    mockApi(baseRoutes());
    renderRoute(`/sbom?clusterId=${ALPHA}`);
    const link = await screen.findByRole('link', { name: /Export PDF/ });
    expect(link).toHaveAttribute('aria-disabled', 'true');
    expect(link).not.toHaveAttribute('href');
    expect(link).toHaveAttribute(
      'title',
      'Select a cluster and a namespace to export the SBOM report as PDF',
    );
  });

  it('lists components with the CVE column linking to the filtered findings', async () => {
    const calls = mockApi(baseRoutes());
    renderRoute(`/sbom/components?q=lib&clusterId=${ALPHA}`);
    const yes = await screen.findByRole('link', { name: 'Yes · 1' });
    expect(yes).toHaveAttribute(
      'href',
      `/findings?imageId=${IMAGE}&q=libexample&clusterId=${ALPHA}`,
    );
    expect(screen.getByText('org.example:jackson-core')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Export CSV/ })).toHaveAttribute(
      'href',
      `/api/v1/sbom/components/export.csv?clusterId=${ALPHA}&q=lib`,
    );
    const request = calls.find((url) => url.pathname === '/api/v1/sbom/components');
    expect(request?.searchParams.get('q')).toBe('lib');
  });

  it('lists images with a CycloneDX download', async () => {
    mockApi(baseRoutes());
    renderRoute('/sbom/images');
    const link = await screen.findByRole('link', {
      name: `Download the CycloneDX SBOM of ${sbomImage.reference}`,
    });
    expect(link).toHaveAttribute('href', `/api/v1/sbom/images/${IMAGE}/cyclonedx.json`);
    expect(screen.getByRole('link', { name: sbomImage.reference })).toHaveAttribute(
      'href',
      `/images/${IMAGE}?tab=sbom`,
    );
  });
});

describe('image page', () => {
  const imageSummary = {
    id: IMAGE,
    reference: sbomImage.reference,
    registry: sbomImage.registry,
    repository: sbomImage.repository,
    tag: sbomImage.tag,
    digest: sbomImage.digest,
    os: 'alpine 3.20.1',
    osEosl: false,
    scanner: 'Trivy 0.69.3',
    scannedAt: '2026-11-28T19:00:00.000Z',
    workloads: 2,
    clusters: 1,
    totals: {
      occurrences: 4,
      uniqueVulnerabilities: 4,
      fixable: 2,
      bySeverity: { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 1, UNKNOWN: 0 },
    },
  };

  it('has Vulnerabilities and SBOM tabs, with the CycloneDX download', async () => {
    mockApi({
      ...baseRoutes(),
      [`/api/v1/images/${IMAGE}`]: imageSummary,
      [`/api/v1/sbom/images/${IMAGE}`]: sbomImage,
      '/api/v1/findings': { items: [], page: 1, pageSize: 50, total: 0 },
    });
    const user = userEvent.setup();
    renderRoute(`/images/${IMAGE}`);
    expect(await screen.findByRole('heading', { name: sbomImage.reference })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Vulnerabilities' })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    expect(await screen.findByText('No vulnerabilities in this image.')).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'SBOM' }));
    expect(await screen.findByRole('link', { name: /Download CycloneDX/ })).toHaveAttribute(
      'href',
      `/api/v1/sbom/images/${IMAGE}/cyclonedx.json`,
    );
    expect(await screen.findByText('libexample')).toBeInTheDocument();
  });

  it('says the SBOM is unavailable when the image has none in scope', async () => {
    mockApi({
      ...baseRoutes(),
      [`/api/v1/images/${IMAGE}`]: imageSummary,
      [`/api/v1/sbom/images/${IMAGE}`]: () => ({
        status: 404,
        body: { type: 'about:blank', title: 'Not Found', status: 404 },
      }),
      '/api/v1/findings': { items: [], page: 1, pageSize: 50, total: 0 },
    });
    renderRoute(`/images/${IMAGE}?tab=sbom`);
    expect(
      await screen.findByText(/SBOM unavailable: no SBOM report of this image/),
    ).toBeInTheDocument();
    // On the SBOM tab, the image page belongs to the SBOM group of the side menu.
    const list = screen.getByRole('list', { name: 'SBOM' });
    expect(within(list).getByRole('link', { name: 'Images' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(screen.queryByRole('list', { name: 'Vulnerabilities' })).not.toBeInTheDocument();
  });
});
