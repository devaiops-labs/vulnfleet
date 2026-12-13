import type { ReactNode } from 'react';
import type { Overview, Severity, TrendPoint } from '@vulnfleet/shared';
import { Link } from 'react-router';
import { ChangeBadge } from '@/components/dashboard/change-badge';
import { FigureLabel, Panel } from '@/components/dashboard/panel';
import { formatShare, SeverityShareBar } from '@/components/dashboard/severity';
import { Sparkline } from '@/components/dashboard/sparkline';
import { useCountedSeverities } from '@/features/settings/queries';
import { toQueryString } from '@/lib/api';
import { formatNumber } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';
import { changeOver } from '@/lib/trend-delta';
import { expandDays } from './severity-trend';
import { useTrend } from './queries';

/**
 * History behind the headline figures: 31 days, so that "30 days ago" is in it; the
 * sparklines show the last 30.
 */
function useHistory(clusterId: string | undefined) {
  const query = useTrend({ days: 31, ...(clusterId ? { clusterId } : {}) });
  const points: TrendPoint[] = query.data?.points ?? [];
  const days = query.data ? expandDays(query.data) : { dates: [], points: [] };
  // points: snapshots only (for comparisons); dates/daily: every day, gaps as null (charts).
  return { points, dates: days.dates.slice(-30), daily: days.points.slice(-30) };
}

/**
 * The headline of the overview, as a trading screen shows a position: total exposure in
 * one large figure, its change over 7 and 30 days, the last 30 days as an area, and the
 * split by severity. Next to it, the severity ledger.
 */
export function ExposurePanels({
  overview,
  clusterId,
}: {
  overview: Overview;
  clusterId: string | undefined;
}) {
  const history = useHistory(clusterId);
  const counted = useCountedSeverities();
  const current = overview.totals.occurrences;
  const occurrences = (p: TrendPoint) => p.occurrences;
  return (
    <div className="grid gap-4 2xl:grid-cols-3">
      <Panel
        title="Total exposure"
        meta={<span>Occurrences, last 30 days</span>}
        className="2xl:col-span-2"
        data-testid="exposure-panel"
      >
        <div className="grid gap-6 lg:grid-cols-[minmax(0,auto)_minmax(0,1fr)] lg:items-end">
          <div className="flex flex-col gap-2">
            <p
              className="text-5xl leading-none font-semibold tracking-tight"
              data-testid="exposure-value"
            >
              {formatNumber(current)}
            </p>
            <p className="text-sm text-muted-foreground">
              occurrences in {formatNumber(overview.images)} images and{' '}
              {formatNumber(overview.reports)} workloads
            </p>
            <div className="flex flex-wrap gap-2">
              <ChangeBadge
                change={changeOver(history.points, current, occurrences, 7)}
                period="7d"
              />
              <ChangeBadge
                change={changeOver(history.points, current, occurrences, 30)}
                period="30d"
              />
            </div>
          </div>
          <Sparkline
            label="Occurrences per day"
            dates={history.dates}
            values={history.daily.map((p) => p?.occurrences ?? null)}
            height={88}
          />
        </div>
        <div className="mt-6">
          <SeverityShareBar counts={overview.totals.bySeverity} />
        </div>
      </Panel>
      <Panel title="Severity ledger" meta={<span>vs 7 days ago</span>} bodyClassName="p-0">
        <table className="w-full text-sm" data-testid="severity-ledger">
          <thead>
            <tr className="border-b text-[11px] tracking-[0.06em] text-muted-foreground uppercase">
              <th scope="col" className="px-4 py-2 text-left font-medium">
                Severity
              </th>
              <th scope="col" className="px-2 py-2 text-right font-medium">
                Occurrences
              </th>
              <th scope="col" className="px-2 py-2 text-right font-medium">
                Share
              </th>
              <th scope="col" className="px-4 py-2 text-right font-medium">
                Change
              </th>
            </tr>
          </thead>
          <tbody>
            {counted.map((severity) => (
              <LedgerRow
                key={severity}
                severity={severity}
                value={overview.totals.bySeverity[severity]}
                total={current}
                points={history.points}
                clusterId={clusterId}
              />
            ))}
            <tr className="border-t font-medium">
              <th scope="row" className="px-4 py-2.5 text-left">
                Total
              </th>
              <td className="px-2 py-2.5 text-right tabular-nums">{formatNumber(current)}</td>
              <td className="px-2 py-2.5 text-right tabular-nums">{current > 0 ? '100%' : '0%'}</td>
              <td className="px-4 py-2.5 text-right">
                <ChangeBadge
                  change={changeOver(history.points, current, occurrences, 7)}
                  period="7d"
                />
              </td>
            </tr>
          </tbody>
        </table>
      </Panel>
    </div>
  );
}

function LedgerRow({
  severity,
  value,
  total,
  points,
  clusterId,
}: {
  severity: Severity;
  value: number;
  total: number;
  points: TrendPoint[];
  clusterId: string | undefined;
}) {
  return (
    <tr className="border-b last:border-b-0 hover:bg-muted/40">
      <th scope="row" className="px-4 py-2.5 text-left font-normal">
        <Link
          to={`/findings${toQueryString({ severity, clusterId })}`}
          className="inline-flex items-center gap-2 hover:underline"
        >
          <span
            data-severity-mark
            aria-hidden
            className="size-2.5 rounded-sm"
            style={{ backgroundColor: SEVERITY_COLOR[severity] }}
          />
          {SEVERITY_LABEL[severity]}
        </Link>
      </th>
      <td className="px-2 py-2.5 text-right font-medium tabular-nums">{formatNumber(value)}</td>
      <td className="px-2 py-2.5 text-right text-muted-foreground tabular-nums">
        {formatShare(value, total)}
      </td>
      <td className="px-4 py-2.5 text-right">
        <ChangeBadge
          change={changeOver(points, value, (p) => p.bySeverity[severity], 7)}
          period="7d"
        />
      </td>
    </tr>
  );
}

/**
 * Key figures under the headline: each with its 7-day change and a 30-day sparkline, or a
 * meter for a ratio. Increases are bad for vulnerabilities and good for fix coverage.
 */
export function KeyFigures({
  overview,
  clusterId,
}: {
  overview: Overview;
  clusterId: string | undefined;
}) {
  const history = useHistory(clusterId);
  const top = useCountedSeverities()[0] ?? 'CRITICAL';
  const { totals } = overview;
  const coverage = totals.occurrences === 0 ? 0 : totals.fixable / totals.occurrences;
  const stale = overview.clusters.filter((cluster) => cluster.stale).length;
  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <FigurePanel
        label="Unique vulnerabilities"
        value={totals.uniqueVulnerabilities}
        change={
          <ChangeBadge
            change={changeOver(
              history.points,
              totals.uniqueVulnerabilities,
              (p) => p.uniqueVulnerabilities,
              7,
            )}
            period="7d"
          />
        }
      >
        <Sparkline
          label="Unique vulnerabilities per day"
          dates={history.dates}
          values={history.daily.map((p) => p?.uniqueVulnerabilities ?? null)}
          height={40}
        />
      </FigurePanel>
      <FigurePanel
        label={`${SEVERITY_LABEL[top]} occurrences`}
        value={totals.bySeverity[top]}
        change={
          <ChangeBadge
            change={changeOver(history.points, totals.bySeverity[top], (p) => p.bySeverity[top], 7)}
            period="7d"
          />
        }
      >
        <Sparkline
          label={`${SEVERITY_LABEL[top]} occurrences per day`}
          dates={history.dates}
          values={history.daily.map((p) => p?.bySeverity[top] ?? null)}
          height={40}
          color={SEVERITY_COLOR[top]}
        />
      </FigurePanel>
      <FigurePanel
        label="Fix available"
        value={totals.fixable}
        change={
          <ChangeBadge
            change={changeOver(history.points, totals.fixable, (p) => p.fixable, 7)}
            period="7d"
          />
        }
      >
        <div className="flex flex-col gap-1.5" data-testid="fix-coverage">
          <div className="flex items-baseline justify-between text-xs text-muted-foreground">
            <span>Fix coverage</span>
            <span className="font-medium text-foreground tabular-nums">
              {formatShare(totals.fixable, totals.occurrences)}
            </span>
          </div>
          <div
            role="meter"
            aria-label="Occurrences with a fixed version"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(coverage * 100)}
            className="h-2 w-full overflow-hidden rounded-full bg-success/15"
          >
            <div
              className="h-full rounded-full bg-success"
              style={{ width: `${coverage * 100}%` }}
            />
          </div>
          <p className="text-xs text-muted-foreground">Occurrences with a fixed version</p>
        </div>
      </FigurePanel>
      <FigurePanel label="Footprint" value={overview.clusters.length} unit="clusters">
        <dl className="grid grid-cols-3 gap-2 text-xs">
          {[
            ['Namespaces', overview.clusters.reduce((sum, c) => sum + c.namespaces, 0)],
            ['Workloads', overview.reports],
            ['Images', overview.images],
          ].map(([label, value]) => (
            <div key={label} className="flex min-w-0 flex-col">
              <dt className="truncate text-muted-foreground" title={String(label)}>
                {label}
              </dt>
              <dd className="text-sm font-medium tabular-nums">{formatNumber(Number(value))}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-2 text-xs text-muted-foreground">
          {stale === 0
            ? 'All cluster data is fresh'
            : `${formatNumber(stale)} ${stale === 1 ? 'cluster has' : 'clusters have'} stale data`}
        </p>
      </FigurePanel>
    </div>
  );
}

function FigurePanel({
  label,
  value,
  unit,
  change,
  children,
}: {
  label: string;
  value: number;
  unit?: string;
  change?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section
      className="flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-4"
      aria-label={label}
    >
      <div className="flex flex-col gap-1.5">
        <FigureLabel>{label}</FigureLabel>
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <p className="text-3xl font-semibold tracking-tight">
            {formatNumber(value)}
            {unit && (
              <span className="ml-1.5 text-sm font-normal text-muted-foreground">{unit}</span>
            )}
          </p>
          {change}
        </div>
      </div>
      <div className="mt-auto">{children}</div>
    </section>
  );
}
