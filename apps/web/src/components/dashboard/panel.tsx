import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

/**
 * A dashboard panel: a compact header row (small caps title, optional figures or actions
 * on the right) over a hairline, then the content. Panels sit edge to edge in a grid.
 */
export function Panel({
  title,
  meta,
  className,
  bodyClassName,
  children,
  ...props
}: Omit<ComponentProps<'section'>, 'title'> & {
  title: ReactNode;
  meta?: ReactNode;
  bodyClassName?: string;
}) {
  return (
    <section
      className={cn(
        'flex min-w-0 flex-col rounded-lg border bg-card text-card-foreground',
        className,
      )}
      {...props}
    >
      <header className="flex min-h-10 items-center justify-between gap-3 border-b px-4 py-2">
        <h2 className="text-[11px] font-semibold tracking-[0.08em] text-muted-foreground uppercase">
          {title}
        </h2>
        {meta && (
          <div className="flex items-center gap-2 text-xs text-muted-foreground">{meta}</div>
        )}
      </header>
      <div className={cn('flex-1 p-4', bodyClassName)}>{children}</div>
    </section>
  );
}

/** Small caps label of a figure. */
export function FigureLabel({ className, ...props }: ComponentProps<'p'>) {
  return (
    <p
      className={cn(
        'text-[11px] font-medium tracking-[0.08em] text-muted-foreground uppercase',
        className,
      )}
      {...props}
    />
  );
}
