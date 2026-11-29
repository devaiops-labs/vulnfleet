import { CircleCheck, CircleSlash } from 'lucide-react';
import { cn } from '@/lib/utils';

/**
 * Fixed version, or "No fix yet". Icon and words, never color alone. Versions come from
 * cluster reports and are rendered as text.
 */
export function FixedVersion({
  version,
  className,
}: {
  version: string | null;
  className?: string;
}) {
  if (version === null) {
    return (
      <span
        className={cn('inline-flex items-center gap-1 text-xs text-muted-foreground', className)}
      >
        <CircleSlash className="size-3.5 shrink-0" aria-hidden />
        No fix yet
      </span>
    );
  }
  return (
    <span className={cn('inline-flex items-center gap-1 text-xs text-success', className)}>
      <CircleCheck className="size-3.5 shrink-0" aria-hidden />
      <span className="sr-only">Fixed in </span>
      <span className="font-mono">{version}</span>
    </span>
  );
}

/** Package ecosystem (rpm, deb, maven, npm...), as a small neutral tag. */
export function EcosystemTag({ ecosystem }: { ecosystem: string | null }) {
  if (!ecosystem) return null;
  return (
    <span className="rounded border px-1 py-px font-mono text-[10px] leading-none text-muted-foreground uppercase">
      {ecosystem}
    </span>
  );
}

/** First few values, plus "+N more" when the list was cut. */
export function ValueList({
  values,
  total,
  empty,
  mono = true,
}: {
  values: readonly string[];
  total?: number;
  empty: string;
  mono?: boolean;
}) {
  if (values.length === 0) return <span className="text-xs text-muted-foreground">{empty}</span>;
  const more = (total ?? values.length) - values.length;
  return (
    <div className={cn('flex flex-col text-xs', mono && 'font-mono')}>
      {values.map((value) => (
        <span key={value}>{value}</span>
      ))}
      {more > 0 && <span className="font-sans text-muted-foreground">+{more} more</span>}
    </div>
  );
}
