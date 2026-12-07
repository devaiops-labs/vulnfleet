import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { counts, filterOptionsBody, mockApi } from './mock-api';
import { renderRoute } from './render';

const settings = { severities: ['CRITICAL', 'HIGH'], activeSuppressions: 0, updatedAt: null };
const emptyPage = { items: [], page: 1, pageSize: 50, total: 0 };

describe('vulnerabilities counter', () => {
  it('shows how many vulnerabilities match the filters as soon as the page opens', async () => {
    const calls = mockApi({
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/settings/vulnerabilities': settings,
      '/api/v1/vulnerabilities/totals': {
        uniqueVulnerabilities: 1234,
        bySeverity: counts(234, 1000, 0, 0),
        fixable: 900,
        occurrences: 5678,
      },
      '/api/v1/vulnerabilities': { ...emptyPage, total: 1234 },
    });
    renderRoute('/vulnerabilities?severity=CRITICAL,HIGH&q=openssl&page=3&sort=id');
    const strip = await screen.findByTestId('vulnerability-totals');
    await waitFor(() => {
      expect(strip).toHaveTextContent('Unique vulnerabilities1,234');
    });
    expect(strip).toHaveTextContent('Fix available900');
    expect(strip).toHaveTextContent('Occurrences5,678');
    expect(within(strip).getByTestId('total-critical')).toHaveTextContent('Critical23419%');
    expect(within(strip).getByTestId('total-high')).toHaveTextContent('High1,00081%');
    // Only the filters go to the counter, never the page or the sort.
    const request = calls.find((url) => url.pathname === '/api/v1/vulnerabilities/totals');
    expect(request?.searchParams.get('severity')).toBe('CRITICAL,HIGH');
    expect(request?.searchParams.get('q')).toBe('openssl');
    expect(request?.searchParams.has('page')).toBe(false);
    expect(request?.searchParams.has('sort')).toBe(false);
  });

  it('follows a filter change without refetching for a new page', async () => {
    const calls = mockApi({
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/settings/vulnerabilities': settings,
      '/api/v1/vulnerabilities/totals': (url: URL) => ({
        body: {
          uniqueVulnerabilities: url.searchParams.get('severity') === 'CRITICAL' ? 7 : 70,
          bySeverity: counts(7, url.searchParams.get('severity') === 'CRITICAL' ? 0 : 63, 0, 0),
          fixable: 1,
          occurrences: 100,
        },
      }),
      '/api/v1/vulnerabilities': emptyPage,
    });
    renderRoute('/vulnerabilities');
    const strip = await screen.findByTestId('vulnerability-totals');
    await waitFor(() => {
      expect(strip).toHaveTextContent('Unique vulnerabilities70');
    });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /Critical/ }));
    await waitFor(() => {
      expect(screen.getByTestId('vulnerability-totals')).toHaveTextContent(
        'Unique vulnerabilities7',
      );
    });
    expect(calls.filter((url) => url.pathname === '/api/v1/vulnerabilities/totals')).toHaveLength(
      2,
    );
  });

  it('says so when the counter cannot be loaded', async () => {
    mockApi({
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/vulnerabilities/totals': () => ({
        status: 500,
        body: { type: 'about:blank', title: 'Internal Server Error', status: 500 },
      }),
      '/api/v1/vulnerabilities': emptyPage,
    });
    renderRoute('/vulnerabilities');
    expect(
      await screen.findByText('Could not count the vulnerabilities for these filters.'),
    ).toBeInTheDocument();
  });
});

describe('images counter', () => {
  it('shows how many images match the filters and the vulnerabilities they carry', async () => {
    const calls = mockApi({
      '/api/v1/filter-options': filterOptionsBody,
      '/api/v1/settings/vulnerabilities': settings,
      '/api/v1/images/totals': {
        images: 42,
        workloads: 120,
        totals: {
          occurrences: 3456,
          uniqueVulnerabilities: 321,
          fixable: 2000,
          bySeverity: counts(456, 3000, 0, 0),
        },
      },
      '/api/v1/images': { ...emptyPage, total: 42 },
    });
    renderRoute('/images?q=acme&fixable=true');
    const strip = await screen.findByTestId('image-totals');
    await waitFor(() => {
      expect(strip).toHaveTextContent('Images42');
    });
    expect(strip).toHaveTextContent('In 120 workloads');
    expect(strip).toHaveTextContent('Occurrences3,456');
    expect(strip).toHaveTextContent('Unique vulnerabilities321');
    expect(strip).toHaveTextContent('Fix available2,000');
    expect(within(strip).getByTestId('total-critical')).toHaveTextContent('Critical456');
    const request = calls.find((url) => url.pathname === '/api/v1/images/totals');
    expect(request?.searchParams.get('q')).toBe('acme');
    expect(request?.searchParams.get('fixable')).toBe('true');
  });
});
