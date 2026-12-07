import { ArrowDownRight, ArrowUpRight, Minus } from 'lucide-react';
import { formatDay, formatNumber } from '@/lib/format';
import type { Change } from '@/lib/trend-delta';
import { cn } from '@/lib/utils';

const percentFormat = new Intl.NumberFormat('en-US', {
  maximumFractionDigits: 1,
  signDisplay: 'exceptZero',
});
const signedFormat = new Intl.NumberFormat('en-US', { signDisplay: 'exceptZero' });

/**
 * Change against an earlier day, as a ticker shows it: arrow, signed amount, percentage.
 * For vulnerabilities fewer is better, so a fall is green and a rise is red; the arrow and
 * the words carry the direction too (never color alone).
 */
export function ChangeBadge({
  change,
  period,
  upIsGood = false,
  className,
}: {
  change: Change | null;
  /** "7d", "30d". */
  period: string;
  upIsGood?: boolean;
  className?: string;
}) {
  if (!change) {
    return (
      <span
        className={cn('text-xs text-muted-foreground', className)}
        title={`Not enough history for a ${period} comparison yet`}
      >
        {period}: no history
      </span>
    );
  }
  const direction = change.change > 0 ? 'up' : change.change < 0 ? 'down' : 'flat';
  const good = direction === 'flat' ? null : (direction === 'up') === upIsGood;
  const Icon = direction === 'up' ? ArrowUpRight : direction === 'down' ? ArrowDownRight : Minus;
  const words =
    direction === 'flat'
      ? `unchanged since ${formatDay(change.since)}`
      : `${direction} ${formatNumber(Math.abs(change.change))} since ${formatDay(change.since)}`;
  return (
    <span
      data-testid="change-badge"
      data-direction={direction}
      title={`${formatNumber(change.previous)} on ${formatDay(change.since)}`}
      className={cn(
        'inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-xs font-medium tabular-nums',
        good === null
          ? 'bg-muted text-muted-foreground'
          : good
            ? 'bg-success/12 text-success'
            : 'bg-destructive/12 text-destructive',
        className,
      )}
    >
      <Icon className="size-3.5" aria-hidden />
      <span aria-hidden>
        {signedFormat.format(change.change)}
        {change.percent !== null && ` (${percentFormat.format(change.percent)}%)`}
      </span>
      <span className="font-normal opacity-80" aria-hidden>
        {period}
      </span>
      <span className="sr-only">{words}</span>
    </span>
  );
}
