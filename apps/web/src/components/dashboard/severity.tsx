import type { SeverityCounts } from '@vulnfleet/shared';
import { formatNumber } from '@/lib/format';
import {
  SEVERITIES,
  SEVERITY_COLOR,
  SEVERITY_INK,
  SEVERITY_LABEL,
  severityTotal,
  type Severity,
} from '@/lib/severity';
import { cn } from '@/lib/utils';
import { useCountedSeverities } from '@/features/settings/queries';

/** Columns of compact tables: counted severities, without Unknown unless it is alone. */
function useColumnSeverities(): readonly Severity[] {
  const counted = useCountedSeverities();
  const known = counted.filter((severity) => severity !== 'UNKNOWN');
  return known.length > 0 ? known : counted;
}

/** Color swatch plus the severity name: never color alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-sm whitespace-nowrap">
      <span
        data-severity-mark
        aria-hidden
        className="size-2.5 rounded-sm"
        style={{ backgroundColor: SEVERITY_COLOR[severity] }}
      />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

/**
 * One horizontal bar split by severity (part-to-whole), with a legend that carries the
 * numbers. Segments are separated by a 2px surface gap; each has a hover title.
 */
export function SeverityBar({
  counts,
  showLegend = true,
  className,
}: {
  counts: SeverityCounts;
  showLegend?: boolean;
  className?: string;
}) {
  const counted = useCountedSeverities();
  const total = severityTotal(counts);
  const present = SEVERITIES.filter((severity) => counts[severity] > 0);
  const summary = counted.map((s) => `${SEVERITY_LABEL[s]} ${formatNumber(counts[s])}`).join(', ');
  return (
    <div className={cn('flex flex-col gap-2', className)}>
      <div
        role="img"
        aria-label={total === 0 ? 'No vulnerabilities' : summary}
        className="flex h-2.5 w-full gap-[2px] overflow-hidden rounded-full bg-muted"
      >
        {present.map((severity) => (
          <div
            key={severity}
            data-severity-mark
            title={`${SEVERITY_LABEL[severity]}: ${formatNumber(counts[severity])}`}
            className="h-full first:rounded-l-full last:rounded-r-full"
            style={{
              width: `${(counts[severity] / total) * 100}%`,
              minWidth: '4px',
              backgroundColor: SEVERITY_COLOR[severity],
            }}
          />
        ))}
      </div>
      {showLegend && (
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {counted.map((severity) => (
            <li key={severity} className="inline-flex items-center gap-1.5">
              <span
                data-severity-mark
                aria-hidden
                className="size-2 rounded-sm"
                style={{ backgroundColor: SEVERITY_COLOR[severity] }}
              />
              <span>{SEVERITY_LABEL[severity]}</span>
              <span className="font-medium text-foreground tabular-nums">
                {formatNumber(counts[severity])}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Compact counts of the counted severities for table cells. */
export function SeverityCells({ counts }: { counts: SeverityCounts }) {
  const columns = useColumnSeverities();
  return (
    <>
      {columns.map((severity) => (
        <td key={severity} className="px-3 py-2 text-right align-top tabular-nums">
          {counts[severity] === 0 ? (
            <span className="text-muted-foreground">0</span>
          ) : (
            formatNumber(counts[severity])
          )}
        </td>
      ))}
    </>
  );
}

export function SeverityHeaderCells() {
  const columns = useColumnSeverities();
  return (
    <>
      {columns.map((severity) => (
        <th key={severity} scope="col" className="px-3 py-2 text-right font-medium">
          <span className="inline-flex items-center justify-end gap-1.5">
            <span
              data-severity-mark
              aria-hidden
              className="size-2 rounded-sm"
              style={{ backgroundColor: SEVERITY_COLOR[severity] }}
            />
            {SEVERITY_LABEL[severity]}
          </span>
        </th>
      ))}
    </>
  );
}

const shareFormat = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });

/** Share of a total as a whole percentage ("<1%" for a small non-zero part). */
export function formatShare(part: number, total: number): string {
  if (total <= 0 || part <= 0) return '0%';
  const percent = (part / total) * 100;
  return percent < 1 ? '<1%' : `${shareFormat.format(percent)}%`;
}

/**
 * The tall segmented bar (28px): one block per severity, its share printed inside when
 * the block is wide enough. The legend below names every part and carries the numbers.
 */
export function SeverityShareBar({
  counts,
  severities,
  emptyLabel = 'No vulnerabilities',
}: {
  counts: SeverityCounts;
  /** Severities to show; the counted severities of the vulnerability settings by default. */
  severities?: readonly Severity[];
  emptyLabel?: string;
}) {
  const countedSeverities = useCountedSeverities();
  const counted = severities ?? countedSeverities;
  const total = severityTotal(counts);
  const present = counted.filter((severity) => counts[severity] > 0);
  const summary = counted
    .map(
      (s) => `${SEVERITY_LABEL[s]} ${formatNumber(counts[s])} (${formatShare(counts[s], total)})`,
    )
    .join(', ');
  return (
    <div className="flex flex-col gap-2.5">
      <div
        role="img"
        aria-label={total === 0 ? emptyLabel : summary}
        className="flex h-7 w-full gap-[2px] overflow-hidden rounded-[4px] bg-muted"
      >
        {present.map((severity) => {
          const share = counts[severity] / total;
          return (
            <div
              key={severity}
              data-severity-mark
              title={`${SEVERITY_LABEL[severity]}: ${formatNumber(counts[severity])} (${formatShare(counts[severity], total)})`}
              className="flex h-full items-center rounded-[4px] px-2 text-xs font-semibold"
              style={{
                width: `${share * 100}%`,
                minWidth: '4px',
                backgroundColor: SEVERITY_COLOR[severity],
                color: SEVERITY_INK[severity],
              }}
            >
              {share >= 0.08 && <span aria-hidden>{formatShare(counts[severity], total)}</span>}
            </div>
          );
        })}
      </div>
      <ul className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted-foreground">
        {counted.map((severity) => (
          <li key={severity} className="inline-flex items-center gap-1.5">
            <span
              data-severity-mark
              aria-hidden
              className="size-2 rounded-sm"
              style={{ backgroundColor: SEVERITY_COLOR[severity] }}
            />
            <span>{SEVERITY_LABEL[severity]}</span>
            <span className="font-medium text-foreground tabular-nums">
              {formatNumber(counts[severity])}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
