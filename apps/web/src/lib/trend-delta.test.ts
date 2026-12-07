import { describe, expect, it } from 'vitest';
import type { TrendPoint } from '@vulnfleet/shared';
import { changeOver } from './trend-delta';

const point = (date: string, occurrences: number, unique: number | null = 1): TrendPoint => ({
  date,
  occurrences,
  fixable: 0,
  uniqueVulnerabilities: unique,
  bySeverity: { CRITICAL: occurrences, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
});

describe('changeOver', () => {
  const points = [
    point('2026-11-01', 200),
    point('2026-11-24', 120, null),
    point('2026-11-28', 100),
    point('2026-12-01', 90),
  ];

  it('compares with the newest snapshot at least N days before the latest one', () => {
    expect(changeOver(points, 80, (p) => p.occurrences, 7)).toEqual({
      previous: 120,
      change: -40,
      percent: (-40 / 120) * 100,
      since: '2026-11-24',
    });
    expect(changeOver(points, 80, (p) => p.occurrences, 30)).toMatchObject({
      previous: 200,
      change: -120,
      since: '2026-11-01',
    });
  });

  it('makes no comparison without enough history or a value', () => {
    expect(changeOver(points, 80, (p) => p.occurrences, 90)).toBeNull();
    expect(changeOver([], 80, (p) => p.occurrences, 7)).toBeNull();
    expect(changeOver(points, 80, (p) => p.uniqueVulnerabilities, 7)).toBeNull();
  });

  it('has no percentage when the previous value was zero', () => {
    expect(
      changeOver([point('2026-11-01', 0), point('2026-11-30', 5)], 5, (p) => p.occurrences, 7),
    ).toMatchObject({ change: 5, percent: null });
  });
});
