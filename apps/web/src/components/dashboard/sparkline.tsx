import { useId, useState, type PointerEvent } from 'react';
import { formatDay, formatNumber } from '@/lib/format';
import { useWidth } from './use-width';

/**
 * A small area chart of one series over days, without axes: the shape of the trend next
 * to a headline number. 2px line, a faint fill, the latest value marked, and a hover
 * readout of any day. Gaps (days without a snapshot) stay gaps.
 */
export function Sparkline({
  label,
  dates,
  values,
  height = 48,
  color = 'var(--series-1)',
}: {
  label: string;
  dates: readonly string[];
  values: readonly (number | null)[];
  height?: number;
  color?: string;
}) {
  const { ref, width } = useWidth(240, 80);
  const [hover, setHover] = useState<number | null>(null);
  const gradient = useId();
  const known = values.filter((v): v is number => v !== null);
  if (known.length === 0) {
    return (
      <p className="text-xs text-muted-foreground" style={{ minHeight: height }}>
        No history yet
      </p>
    );
  }
  const pad = 4;
  const min = Math.min(...known);
  const max = Math.max(...known);
  // A flat series sits in the middle instead of on an edge.
  const span = max - min || Math.max(1, max);
  const low = max === min ? min - span / 2 : min;
  const x = (i: number) => (values.length <= 1 ? width / 2 : (i / (values.length - 1)) * width);
  const y = (v: number) => pad + (height - 2 * pad) * (1 - (v - low) / span);

  let line = '';
  let area = '';
  let run: number[] = [];
  const flush = () => {
    const first = run[0];
    const last = run.at(-1);
    if (first !== undefined && last !== undefined && run.length > 1) {
      const segment = run
        .map((i, k) => `${k === 0 ? 'M' : 'L'}${x(i).toFixed(1)},${y(values[i] ?? 0).toFixed(1)}`)
        .join('');
      line += segment;
      area += `${segment}L${x(last).toFixed(1)},${height}L${x(first).toFixed(1)},${height}Z`;
    }
    run = [];
  };
  values.forEach((v, i) => {
    if (v === null) flush();
    else run.push(i);
  });
  flush();

  const lastIndex = values.findLastIndex((v) => v !== null);
  const lastValue = values[lastIndex] ?? null;
  const shown = hover ?? lastIndex;
  const shownValue = values[shown] ?? null;
  const onPointerMove = (event: PointerEvent<SVGRectElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    const ratio = (event.clientX - box.left) / box.width;
    setHover(Math.min(values.length - 1, Math.max(0, Math.round(ratio * (values.length - 1)))));
  };
  const first = dates[0];
  const lastDate = dates[lastIndex];
  return (
    <div ref={ref} className="relative w-full">
      <svg
        width={width}
        height={height}
        role="img"
        aria-label={`${label}: ${first ? formatDay(first) : ''} to ${lastDate ? formatDay(lastDate) : ''}, from ${formatNumber(known[0] ?? 0)} to ${formatNumber(lastValue ?? 0)}`}
        className="block overflow-visible"
      >
        <defs>
          <linearGradient id={gradient} x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity={0.22} />
            <stop offset="100%" stopColor={color} stopOpacity={0} />
          </linearGradient>
        </defs>
        <path d={area} fill={`url(#${gradient})`} />
        <path
          d={line}
          fill="none"
          stroke={color}
          strokeWidth={2}
          strokeLinejoin="round"
          strokeLinecap="round"
        />
        {shownValue !== null && (
          <circle
            cx={x(shown)}
            cy={y(shownValue)}
            r={4}
            fill={color}
            stroke="var(--card)"
            strokeWidth={2}
          />
        )}
        {hover !== null && (
          <line
            x1={x(hover)}
            x2={x(hover)}
            y1={0}
            y2={height}
            stroke="var(--muted-foreground)"
            strokeWidth={1}
            strokeDasharray="2 3"
          />
        )}
        <rect
          x={0}
          y={0}
          width={width}
          height={height}
          fill="transparent"
          onPointerMove={onPointerMove}
          onPointerLeave={() => {
            setHover(null);
          }}
        />
      </svg>
      {hover !== null && dates[hover] && (
        <div
          role="tooltip"
          className="pointer-events-none absolute -top-8 rounded-md border bg-card px-2 py-1 text-xs whitespace-nowrap shadow-md"
          style={{ left: Math.min(Math.max(x(hover) - 50, 0), Math.max(0, width - 120)) }}
        >
          <span className="text-muted-foreground">{formatDay(dates[hover])}</span>{' '}
          <span className="font-medium tabular-nums">
            {shownValue === null ? 'no snapshot' : formatNumber(shownValue)}
          </span>
        </div>
      )}
    </div>
  );
}
