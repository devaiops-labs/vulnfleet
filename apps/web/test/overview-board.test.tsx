import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ALPHA, counts, filterOptionsBody, mockApi, overviewBody, readyBody } from './mock-api';
import { renderRoute } from './render';

const day = (date: string, occurrences: number, critical: number, unique: number | null) => ({
  date,
  occurrences,
  fixable: Math.floor(occurrences / 2),
  uniqueVulnerabilities: unique,
  bySeverity: counts(critical, occurrences - critical, 0, 0),
});

/** 30 days of history: 20 occurrences a month ago, 15 a week ago, 12 today (as the overview). */
const trend = {
  from: '2026-11-01',
  to: '2026-12-01',
  points: [day('2026-11-01', 20, 5, 12), day('2026-11-24', 15, 2, 9), day('2026-12-01', 12, 3, 9)],
};

const routes = {
  '/health/ready': readyBody('up'),
  '/api/v1/overview': overviewBody,
  '/api/v1/trends': trend,
  '/api/v1/filter-options': filterOptionsBody,
  '/api/v1/settings/vulnerabilities': {
    severities: ['CRITICAL', 'HIGH'],
    activeSuppressions: 0,
    updatedAt: null,
  },
  '/api/v1/images': {
    items: [
      {
        id: '00000000-0000-4000-8000-0000000000e1',
        reference: 'registry.example.com/acme/payments-api:1.4.2',
        registry: 'registry.example.com',
        repository: 'acme/payments-api',
        tag: '1.4.2',
        digest: '',
        os: null,
        osEosl: false,
        scanner: null,
        scannedAt: null,
        workloads: 2,
        clusters: 1,
        totals: {
          occurrences: 6,
          uniqueVulnerabilities: 4,
          fixable: 4,
          bySeverity: counts(2, 1, 0, 0),
        },
      },
    ],
    page: 1,
    pageSize: 5,
    total: 1,
  },
};

describe('overview dashboard', () => {
  it('leads with total exposure and its change over 7 and 30 days', async () => {
    mockApi(routes);
    renderRoute('/');
    const panel = await screen.findByTestId('exposure-panel');
    expect(within(panel).getByTestId('exposure-value')).toHaveTextContent('12');
    const badges = await within(panel).findAllByTestId('change-badge');
    // 12 now against 15 a week ago and 20 a month ago: falling, which is good.
    expect(badges[0]).toHaveTextContent('-3 (-20%)7d');
    expect(badges[0]).toHaveAttribute('data-direction', 'down');
    expect(badges[0]).toHaveTextContent('down 3 since Nov 24');
    expect(badges[1]).toHaveTextContent('-8 (-40%)30d');
    expect(within(panel).getByRole('img', { name: /Occurrences per day/ })).toBeInTheDocument();
  });

  it('lists counted severities in a ledger with share and weekly change', async () => {
    mockApi(routes);
    renderRoute('/');
    await screen.findByTestId('counting-note');
    const ledger = await screen.findByTestId('severity-ledger');
    const critical = within(ledger).getByRole('row', { name: /Critical/ });
    // 3 of 12 occurrences; 2 a week ago, so up by 1 (bad).
    expect(critical).toHaveTextContent('3');
    expect(critical).toHaveTextContent('25%');
    expect(await within(critical).findByTestId('change-badge')).toHaveAttribute(
      'data-direction',
      'up',
    );
    expect(within(critical).getByRole('link', { name: 'Critical' })).toHaveAttribute(
      'href',
      '/findings?severity=CRITICAL',
    );
    // Medium is not counted: not in the ledger.
    expect(within(ledger).queryByRole('row', { name: /Medium/ })).not.toBeInTheDocument();
  });

  it('shows key figures, fix coverage, and the footprint', async () => {
    mockApi(routes);
    renderRoute('/');
    const unique = await screen.findByRole('region', { name: 'Unique vulnerabilities' });
    expect(unique).toHaveTextContent('9');
    // Same 9 as a week ago.
    expect(await within(unique).findByTestId('change-badge')).toHaveAttribute(
      'data-direction',
      'flat',
    );
    expect(screen.getByRole('meter', { name: 'Occurrences with a fixed version' })).toHaveAttribute(
      'aria-valuenow',
      '58',
    );
    const footprint = screen.getByRole('region', { name: 'Footprint' });
    expect(footprint).toHaveTextContent('1clusters');
    expect(footprint).toHaveTextContent('1 cluster has stale data');
  });

  it('ranks namespaces and images as leaderboards with their share', async () => {
    mockApi(routes);
    renderRoute('/');
    const namespaces = await screen.findByRole('table', { name: 'Most affected namespaces' });
    const row = within(namespaces).getByRole('row', { name: /payments/ });
    expect(row).toHaveTextContent('01');
    expect(row).toHaveTextContent('50%');
    expect(within(row).getByRole('link')).toHaveAttribute(
      'href',
      `/findings?clusterId=${ALPHA}&namespace=payments`,
    );
    const images = await screen.findByRole('table', { name: 'Most affected images' });
    expect(within(images).getByRole('row', { name: /payments-api/ })).toHaveTextContent('50%');
  });

  it('says when there is not enough history for a comparison', async () => {
    mockApi({ ...routes, '/api/v1/trends': { ...trend, points: [day('2026-12-01', 12, 3, 9)] } });
    renderRoute('/');
    const panel = await screen.findByTestId('exposure-panel');
    expect(await within(panel).findByText('7d: no history')).toBeInTheDocument();
    expect(within(panel).getByText('30d: no history')).toBeInTheDocument();
  });
});
