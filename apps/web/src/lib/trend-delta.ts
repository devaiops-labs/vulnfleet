import type { TrendPoint } from '@vulnfleet/shared';

export interface Change {
  /** The value it is compared with, from the snapshot of `days` days before the latest. */
  previous: number;
  /** current - previous. */
  change: number;
  /** Relative change in percent; null when the previous value was 0. */
  percent: number | null;
  /** Day of the snapshot compared with (UTC). */
  since: string;
}

function shiftDay(day: string, days: number): string {
  const date = new Date(`${day}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() - days);
  return date.toISOString().slice(0, 10);
}

/**
 * Change of `current` against the newest snapshot at least `days` days older than the
 * latest one. Null when the history is shorter than that, or the value is missing there
 * (unique CVE sets are kept for less time than counts): no made-up comparisons.
 */
export function changeOver(
  points: readonly TrendPoint[],
  current: number,
  value: (point: TrendPoint) => number | null,
  days: number,
): Change | null {
  const latest = points.at(-1);
  if (!latest) return null;
  const target = shiftDay(latest.date, days);
  const base = points.filter((point) => point.date <= target).at(-1);
  if (!base) return null;
  const previous = value(base);
  if (previous === null) return null;
  const change = current - previous;
  return {
    previous,
    change,
    percent: previous === 0 ? null : (change / previous) * 100,
    since: base.date,
  };
}
