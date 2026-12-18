import type { ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';
import type { Severity } from '@vulnfleet/shared';
import { Link } from 'react-router';
import { EmptyState } from '@/components/dashboard/query-state';
import { formatNumber } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';

/** Building blocks of the report overviews (Exposed Secrets, Config Audit). */

export const percent = (part: number, whole: number) =>
  whole === 0 ? '0%' : `${((part / whole) * 100).toFixed(1)}%`;

/** A headline number with an icon; `children` adds a meter under it. */
export function KpiTile({
  icon: Icon,
  label,
  value,
  hint,
  children,
}: {
  icon: LucideIcon;
  label: string;
  value: string;
  hint?: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex gap-3 rounded-lg border bg-card p-4">
      <span
        aria-hidden
        className="flex size-9 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground"
      >
        <Icon className="size-4" />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-sm text-muted-foreground">{label}</p>
        <p className="mt-0.5 text-2xl font-semibold tracking-tight tabular-nums">{value}</p>
        {hint && <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>}
        {children}
      </div>
    </div>
  );
}

/** A thin meter of `part` out of `whole`, for a KpiTile. */
export function KpiMeter({ label, part, whole }: { label: string; part: number; whole: number }) {
  return (
    <div
      className="mt-2 h-1.5 rounded-sm bg-muted"
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={whole}
      aria-valuenow={part}
    >
      <div
        className="h-1.5 rounded-r"
        style={{ width: percent(part, whole), background: 'var(--series-1)' }}
      />
    </div>
  );
}

/** Horizontal bars from a shared baseline, scaled to the largest value; one series. */
export function BarList({
  label,
  entries,
}: {
  label: string;
  entries: readonly { key: string; name: string; value: number; href: string }[];
}) {
  const max = Math.max(1, ...entries.map((entry) => entry.value));
  if (entries.length === 0) return <EmptyState>Nothing to show.</EmptyState>;
  return (
    <ul aria-label={label} className="flex flex-col gap-2.5">
      {entries.map((entry) => (
        <li
          key={entry.key}
          className="grid grid-cols-[minmax(0,10rem)_1fr_auto] items-center gap-3"
          title={`${entry.name}: ${formatNumber(entry.value)}`}
        >
          <Link to={entry.href} className="truncate text-sm hover:underline">
            {entry.name}
          </Link>
          <div className="h-2.5 rounded-sm bg-muted" aria-hidden>
            <div
              className="h-2.5 rounded-r"
              style={{
                width: `${String(Math.max(1.5, (entry.value / max) * 100))}%`,
                background: 'var(--series-1)',
              }}
            />
          </div>
          <span className="w-14 text-right text-xs text-muted-foreground tabular-nums">
            {formatNumber(entry.value)}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Small per-severity counts with a swatch: never color alone. Zero counts are left out. */
export function SeverityChips({
  counts,
  severities,
}: {
  counts: Record<Severity, number>;
  severities: readonly Severity[];
}) {
  const present = severities.filter((severity) => counts[severity] > 0);
  return (
    <span className="inline-flex flex-wrap justify-end gap-2">
      {present.map((severity) => (
        <span
          key={severity}
          className="inline-flex items-center gap-1 text-xs tabular-nums"
          title={SEVERITY_LABEL[severity]}
        >
          <span
            data-severity-mark
            aria-hidden
            className="size-2 rounded-sm"
            style={{ backgroundColor: SEVERITY_COLOR[severity] }}
          />
          <span className="sr-only">{SEVERITY_LABEL[severity]}</span>
          {formatNumber(counts[severity])}
        </span>
      ))}
    </span>
  );
}
