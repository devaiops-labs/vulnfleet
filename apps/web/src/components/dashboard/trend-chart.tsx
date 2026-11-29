import { useEffect, useId, useRef, useState, type PointerEvent } from 'react';
import { formatDay, formatNumber } from '@/lib/format';

export interface TrendSeries {
  key: string;
  label: string;
  /** CSS color for the mark only; labels and values use text colors. */
  color: string;
  values: readonly (number | null)[];
}

const HEIGHT = 220;
const MARGIN = { top: 12, right: 16, bottom: 28, left: 48 };

function niceMax(value: number): number {
  if (value <= 0) return 1;
  const magnitude = 10 ** Math.floor(Math.log10(value));
  const step = [1, 2, 2.5, 5, 10].find((s) => s * magnitude * 4 >= value) ?? 10;
  return step * magnitude * 4;
}

function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(640);
  useEffect(() => {
    const element = ref.current;
    if (!element || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry) setWidth(Math.max(280, Math.floor(entry.contentRect.width)));
    });
    observer.observe(element);
    return () => {
      observer.disconnect();
    };
  }, []);
  return { ref, width };
}

/**
 * Line chart over days: one y-axis, 2px lines, recessive grid, legend for 2+ series,
 * crosshair tooltip on hover, and a table view of the same numbers.
 */
export function TrendChart({
  title,
  dates,
  series,
}: {
  title: string;
  dates: readonly string[];
  series: readonly TrendSeries[];
}) {
  const { ref, width } = useWidth();
  const [hover, setHover] = useState<number | null>(null);
  const [showTable, setShowTable] = useState(false);
  const titleId = useId();

  const innerWidth = width - MARGIN.left - MARGIN.right;
  const innerHeight = HEIGHT - MARGIN.top - MARGIN.bottom;
  const max = niceMax(Math.max(0, ...series.flatMap((s) => s.values.map((v) => v ?? 0))));
  const x = (index: number) =>
    MARGIN.left + (dates.length <= 1 ? innerWidth / 2 : (index / (dates.length - 1)) * innerWidth);
  const y = (value: number) => MARGIN.top + innerHeight - (value / max) * innerHeight;
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * max);
  const xLabels =
    dates.length <= 2
      ? dates.map((_, i) => i)
      : [0, Math.floor((dates.length - 1) / 2), dates.length - 1];

  const path = (values: readonly (number | null)[]) => {
    let d = '';
    let pen = false;
    values.forEach((value, index) => {
      if (value === null) {
        pen = false;
        return;
      }
      d += `${pen ? 'L' : 'M'}${x(index).toFixed(1)},${y(value).toFixed(1)}`;
      pen = true;
    });
    return d;
  };

  const onPointerMove = (event: PointerEvent<SVGRectElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    const ratio = (event.clientX - box.left) / box.width;
    setHover(Math.round(ratio * Math.max(0, dates.length - 1)));
  };

  const tooltipLeft = hover === null ? 0 : Math.min(Math.max(x(hover) + 12, 0), width - 180);

  return (
    <figure aria-labelledby={titleId} className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-4">
        <figcaption id={titleId} className="text-sm font-medium">
          {title}
        </figcaption>
        <button
          type="button"
          className="text-xs text-muted-foreground underline-offset-2 hover:underline"
          onClick={() => {
            setShowTable((value) => !value);
          }}
        >
          {showTable ? 'Show chart' : 'Show table'}
        </button>
      </div>

      {series.length > 1 && (
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {series.map((s) => (
            <li key={s.key} className="inline-flex items-center gap-1.5">
              <span
                aria-hidden
                className="h-0.5 w-3 rounded-full"
                style={{ backgroundColor: s.color }}
              />
              {s.label}
            </li>
          ))}
        </ul>
      )}

      {showTable ? (
        <div className="max-h-72 overflow-auto rounded-md border">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-muted text-muted-foreground">
              <tr>
                <th scope="col" className="px-2 py-1 text-left font-medium">
                  Day (UTC)
                </th>
                {series.map((s) => (
                  <th key={s.key} scope="col" className="px-2 py-1 text-right font-medium">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {dates.map((date, index) => (
                <tr key={date} className="border-t">
                  <td className="px-2 py-1">{date}</td>
                  {series.map((s) => (
                    <td key={s.key} className="px-2 py-1 text-right tabular-nums">
                      {s.values[index] == null ? '–' : formatNumber(s.values[index])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div ref={ref} className="relative w-full">
          <svg
            width={width}
            height={HEIGHT}
            role="img"
            aria-label={`${title}, ${String(dates.length)} days`}
          >
            {ticks.map((tick) => (
              <g key={tick}>
                <line
                  x1={MARGIN.left}
                  x2={width - MARGIN.right}
                  y1={y(tick)}
                  y2={y(tick)}
                  stroke="var(--chart-grid)"
                  strokeWidth={1}
                />
                <text
                  x={MARGIN.left - 8}
                  y={y(tick)}
                  textAnchor="end"
                  dominantBaseline="middle"
                  className="fill-muted-foreground text-[11px] tabular-nums"
                >
                  {formatNumber(tick)}
                </text>
              </g>
            ))}
            {xLabels.map((index) => (
              <text
                key={index}
                x={x(index)}
                y={HEIGHT - 8}
                textAnchor={
                  index === 0 && dates.length > 1
                    ? 'start'
                    : index === dates.length - 1 && dates.length > 1
                      ? 'end'
                      : 'middle'
                }
                className="fill-muted-foreground text-[11px]"
              >
                {dates[index] ? formatDay(dates[index]) : ''}
              </text>
            ))}
            {series.map((s) => (
              <g key={s.key}>
                <path
                  d={path(s.values)}
                  fill="none"
                  stroke={s.color}
                  strokeWidth={2}
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
                {dates.length === 1 && s.values[0] != null && (
                  <circle
                    cx={x(0)}
                    cy={y(s.values[0])}
                    r={4}
                    fill={s.color}
                    stroke="var(--card)"
                    strokeWidth={2}
                  />
                )}
              </g>
            ))}
            {hover !== null && dates[hover] && (
              <g pointerEvents="none">
                <line
                  x1={x(hover)}
                  x2={x(hover)}
                  y1={MARGIN.top}
                  y2={MARGIN.top + innerHeight}
                  stroke="var(--muted-foreground)"
                  strokeWidth={1}
                  strokeDasharray="3 3"
                />
                {series.map((s) => {
                  const value = s.values[hover];
                  return value == null ? null : (
                    <circle
                      key={s.key}
                      cx={x(hover)}
                      cy={y(value)}
                      r={4}
                      fill={s.color}
                      stroke="var(--card)"
                      strokeWidth={2}
                    />
                  );
                })}
              </g>
            )}
            <rect
              x={MARGIN.left}
              y={MARGIN.top}
              width={innerWidth}
              height={innerHeight}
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
              className="pointer-events-none absolute top-2 w-44 rounded-md border bg-card p-2 text-xs shadow-md"
              style={{ left: tooltipLeft }}
            >
              <p className="mb-1 font-medium">{formatDay(dates[hover])}</p>
              {series.every((s) => s.values[hover] == null) && (
                <p className="mb-1 text-muted-foreground">No snapshot for this day</p>
              )}
              <ul className="flex flex-col gap-0.5">
                {series.map((s) => (
                  <li key={s.key} className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                      <span
                        aria-hidden
                        className="size-2 rounded-sm"
                        style={{ backgroundColor: s.color }}
                      />
                      {s.label}
                    </span>
                    <span className="tabular-nums">
                      {s.values[hover] == null ? '–' : formatNumber(s.values[hover])}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </figure>
  );
}
