import type { SeverityCounts } from '@vulnfleet/shared';
import type { ReactNode } from 'react';
import { useCountedSeverities } from '@/features/settings/queries';
import { formatNumber } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL, type Severity } from '@/lib/severity';
import { cn } from '@/lib/utils';
import { formatShare } from './severity';

export interface StripFigure {
  label: string;
  value: number;
  hint?: ReactNode | undefined;
  /** The headline of the strip: larger. */
  primary?: boolean;
}

/**
 * Counters of a filtered list, shown as soon as the page opens: figures side by side with
 * hairline dividers, then the split by severity. `stale` dims the numbers while the
 * counts for new filters load (the previous ones stay on screen meanwhile).
 */
export function TotalsStrip({
  label,
  figures,
  bySeverity,
  severityNote,
  pending,
  stale,
  error,
  testId,
  severities,
}: {
  label: string;
  figures: readonly StripFigure[];
  bySeverity?: SeverityCounts | undefined;
  /** Severities to show; the counted severities of the vulnerability settings by default. */
  severities?: readonly Severity[] | undefined;
  severityNote?: string;
  pending: boolean;
  stale: boolean;
  error: boolean;
  testId: string;
}) {
  const countedSeverities = useCountedSeverities();
  const counted = severities ?? countedSeverities;
  if (error) {
    return (
      <p
        role="alert"
        className="rounded-md border border-destructive/40 p-3 text-sm text-destructive"
      >
        Could not count the {label} for these filters.
      </p>
    );
  }
  const total = bySeverity ? counted.reduce((sum, s) => sum + bySeverity[s], 0) : 0;
  return (
    <section
      aria-label={`${label[0]?.toUpperCase() ?? ''}${label.slice(1)} matching the filters`}
      aria-busy={pending || stale}
      data-testid={testId}
      className={cn(
        'grid rounded-lg border bg-card transition-opacity md:grid-cols-[minmax(0,auto)_minmax(0,1fr)]',
        stale && 'opacity-60',
      )}
    >
      <dl className="flex flex-wrap divide-x border-b md:border-r md:border-b-0">
        {figures.map((figure) => (
          <div key={figure.label} className="flex min-w-36 flex-col gap-1 px-4 py-3">
            <dt className="text-[11px] font-medium tracking-[0.08em] text-muted-foreground uppercase">
              {figure.label}
            </dt>
            <dd
              className={cn(
                'font-semibold tracking-tight',
                figure.primary ? 'text-3xl' : 'text-2xl',
              )}
            >
              {pending ? (
                <span className="text-muted-foreground">–</span>
              ) : (
                formatNumber(figure.value)
              )}
            </dd>
            {figure.hint && <dd className="text-xs text-muted-foreground">{figure.hint}</dd>}
          </div>
        ))}
      </dl>
      {bySeverity && (
        <div className="flex min-w-0 flex-col justify-center gap-2 px-4 py-3">
          <p className="text-[11px] font-medium tracking-[0.08em] text-muted-foreground uppercase">
            By severity{severityNote ? ` · ${severityNote}` : ''}
          </p>
          <ul className="flex flex-wrap gap-2">
            {counted.map((severity) => (
              <li
                key={severity}
                data-testid={`total-${severity.toLowerCase()}`}
                className="inline-flex items-center gap-2 rounded-md border px-2.5 py-1 text-sm"
              >
                <span
                  data-severity-mark
                  aria-hidden
                  className="size-2.5 rounded-sm"
                  style={{ backgroundColor: SEVERITY_COLOR[severity] }}
                />
                <span className="text-muted-foreground">{SEVERITY_LABEL[severity]}</span>
                <span className="font-semibold tabular-nums">
                  {pending ? '–' : formatNumber(bySeverity[severity])}
                </span>
                {!pending && total > 0 && (
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {formatShare(bySeverity[severity], total)}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
