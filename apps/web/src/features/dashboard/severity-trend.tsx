import type { Trend } from '@vulnfleet/shared';
import { useState } from 'react';
import { QueryState } from '@/components/dashboard/query-state';
import { TrendChart, type TrendSeries } from '@/components/dashboard/trend-chart';
import { useCountedSeverities } from '@/features/settings/queries';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';
import { cn } from '@/lib/utils';
import { useTrend } from './queries';

const RANGES = [7, 30, 90] as const;

/** Every UTC day from..to; days without a snapshot stay null (a gap, not a zero). */
export function expandDays(trend: Trend) {
  const byDate = new Map(trend.points.map((point) => [point.date, point]));
  const dates: string[] = [];
  for (
    let day = new Date(`${trend.from}T00:00:00Z`);
    day <= new Date(`${trend.to}T00:00:00Z`);
    day.setUTCDate(day.getUTCDate() + 1)
  ) {
    dates.push(day.toISOString().slice(0, 10));
  }
  // Start at the first day with data, so a new installation is not a flat line of gaps.
  const first = dates.findIndex((date) => byDate.has(date));
  const visible = first === -1 ? [] : dates.slice(first);
  return { dates: visible, points: visible.map((date) => byDate.get(date) ?? null) };
}

export function SeverityTrend({
  clusterId,
  namespace,
}: {
  clusterId?: string;
  namespace?: string;
}) {
  const [days, setDays] = useState<(typeof RANGES)[number]>(30);
  const counted = useCountedSeverities();
  const query = useTrend({
    days,
    ...(clusterId ? { clusterId } : {}),
    ...(namespace !== undefined ? { namespace } : {}),
  });
  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-1" role="group" aria-label="Time range">
        {RANGES.map((range) => (
          <button
            key={range}
            type="button"
            aria-pressed={days === range}
            onClick={() => {
              setDays(range);
            }}
            className={cn(
              'rounded-md border px-2.5 py-1 text-xs',
              days === range ? 'border-foreground bg-accent font-medium' : 'text-muted-foreground',
            )}
          >
            {range} days
          </button>
        ))}
      </div>
      <QueryState query={query} label="trends">
        {(trend) => {
          const { dates, points } = expandDays(trend);
          if (dates.length === 0) {
            return (
              <p className="text-sm text-muted-foreground">
                No history yet. Trends appear after the first sync.
              </p>
            );
          }
          const severitySeries: TrendSeries[] = counted.map((severity) => ({
            key: severity,
            label: SEVERITY_LABEL[severity],
            color: SEVERITY_COLOR[severity],
            values: points.map((p) => (p ? p.bySeverity[severity] : null)),
          }));
          return (
            <div className="grid gap-6 lg:grid-cols-2">
              <TrendChart title="Occurrences by severity" dates={dates} series={severitySeries} />
              <TrendChart
                title="Unique vulnerabilities"
                dates={dates}
                series={[
                  {
                    key: 'unique',
                    label: 'Unique vulnerabilities',
                    color: 'var(--series-1)',
                    values: points.map((p) => p?.uniqueVulnerabilities ?? null),
                  },
                ]}
              />
            </div>
          );
        }}
      </QueryState>
    </div>
  );
}
