import type { SeverityCounts } from '@vulnfleet/shared';
import { formatNumber } from '@/lib/format';
import {
  SEVERITIES,
  SEVERITY_COLOR,
  SEVERITY_LABEL,
  severityTotal,
  type Severity,
} from '@/lib/severity';
import { cn } from '@/lib/utils';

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
  const total = severityTotal(counts);
  const present = SEVERITIES.filter((severity) => counts[severity] > 0);
  const summary = SEVERITIES.map((s) => `${SEVERITY_LABEL[s]} ${formatNumber(counts[s])}`).join(
    ', ',
  );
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
          {SEVERITIES.map((severity) => (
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

/** Compact critical/high counts for table cells. */
export function SeverityCells({ counts }: { counts: SeverityCounts }) {
  return (
    <>
      {SEVERITIES.slice(0, 4).map((severity) => (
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
  return (
    <>
      {SEVERITIES.slice(0, 4).map((severity) => (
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
