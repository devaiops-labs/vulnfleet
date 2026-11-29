import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

/** `relative` keeps screen-reader-only text (absolutely positioned) inside the scroll area. */
export function DataTable({ className, ...props }: ComponentProps<'table'>) {
  return (
    <div className="relative overflow-x-auto rounded-lg border">
      <table className={cn('w-full text-sm', className)} {...props} />
    </div>
  );
}

export function Th({ className, ...props }: ComponentProps<'th'>) {
  return (
    <th
      scope="col"
      className={cn('px-3 py-2 text-left font-medium whitespace-nowrap', className)}
      {...props}
    />
  );
}

/**
 * Cells do not wrap by default, so short values (numbers, dates, names) stay on
 * one line. Long free text opts in with `whitespace-normal` or truncates with a
 * `title` tooltip; the table scrolls sideways only when it still does not fit.
 */
export function Td({ className, ...props }: ComponentProps<'td'>) {
  return <td className={cn('px-3 py-2 align-top whitespace-nowrap', className)} {...props} />;
}

export const theadClass = 'border-b bg-muted/50 text-muted-foreground';
export const rowClass = 'border-b last:border-0 hover:bg-muted/40';

/** Header that toggles "field" / "-field" in the sort parameter. */
export function SortableTh({
  field,
  sort,
  onSort,
  children,
  align = 'left',
  defaultDescending = false,
}: {
  field: string;
  sort: string;
  onSort: (sort: string) => void;
  children: ReactNode;
  align?: 'left' | 'right';
  defaultDescending?: boolean;
}) {
  const active = sort === field || sort === `-${field}`;
  const descending = sort === `-${field}`;
  const next = active
    ? descending
      ? field
      : `-${field}`
    : defaultDescending
      ? `-${field}`
      : field;
  const Icon = !active ? ArrowUpDown : descending ? ArrowDown : ArrowUp;
  return (
    <th
      scope="col"
      aria-sort={active ? (descending ? 'descending' : 'ascending') : 'none'}
      className={cn(
        'px-3 py-2 font-medium whitespace-nowrap',
        align === 'right' ? 'text-right' : 'text-left',
      )}
    >
      <button
        type="button"
        onClick={() => {
          onSort(next);
        }}
        className="inline-flex items-center gap-1 hover:text-foreground"
      >
        {children}
        <Icon className="size-3.5" aria-hidden />
      </button>
    </th>
  );
}

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const first = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const last = Math.min(total, page * pageSize);
  return (
    <nav aria-label="Pagination" className="flex items-center justify-between gap-4 text-sm">
      <p className="text-muted-foreground">
        {first}–{last} of {total}
      </p>
      <div className="flex gap-2">
        <button
          type="button"
          className="rounded-md border px-3 py-1 disabled:opacity-50"
          disabled={page <= 1}
          onClick={() => {
            onPage(page - 1);
          }}
        >
          Previous
        </button>
        <button
          type="button"
          className="rounded-md border px-3 py-1 disabled:opacity-50"
          disabled={page >= pages}
          onClick={() => {
            onPage(page + 1);
          }}
        >
          Next
        </button>
      </div>
    </nav>
  );
}
