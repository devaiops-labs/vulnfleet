import { describe, expect, it } from 'vitest';
import { toQueryString } from '@/lib/api';
import { expandDays } from './severity-trend';

const point = (date: string, occurrences: number) => ({
  date,
  occurrences,
  fixable: 0,
  uniqueVulnerabilities: occurrences,
  bySeverity: { CRITICAL: occurrences, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
});

describe('expandDays', () => {
  it('starts at the first day with data and leaves missing days as gaps', () => {
    const result = expandDays({
      from: '2026-11-20',
      to: '2026-11-25',
      points: [point('2026-11-22', 5), point('2026-11-24', 7)],
    });
    expect(result.dates).toEqual(['2026-11-22', '2026-11-23', '2026-11-24', '2026-11-25']);
    expect(result.points.map((p) => p?.occurrences ?? null)).toEqual([5, null, 7, null]);
  });

  it('returns nothing without data', () => {
    expect(expandDays({ from: '2026-11-20', to: '2026-11-25', points: [] }).dates).toEqual([]);
  });
});

describe('toQueryString', () => {
  it('keeps an empty namespace (cluster-scoped) and drops undefined values', () => {
    expect(
      toQueryString({ namespace: '', q: undefined, severity: ['CRITICAL', 'HIGH'], page: 2 }),
    ).toBe('?namespace=&severity=CRITICAL%2CHIGH&page=2');
    expect(toQueryString({ severity: [] })).toBe('');
  });
});
