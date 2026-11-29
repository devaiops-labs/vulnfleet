import type { UseQueryResult } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { ApiError } from '@/lib/api';

/** Loading, error, and success states of a query, with accessible roles. */
export function QueryState<T>({
  query,
  label,
  children,
}: {
  query: UseQueryResult<T>;
  label: string;
  children: (data: T) => ReactNode;
}) {
  if (query.isPending) {
    return (
      <p role="status" className="py-8 text-sm text-muted-foreground">
        Loading {label}…
      </p>
    );
  }
  if (query.isError) {
    const error = query.error;
    const detail =
      error instanceof ApiError
        ? (error.problem?.detail ?? error.problem?.title ?? error.message)
        : 'The API could not be reached.';
    return (
      <p
        role="alert"
        className="rounded-md border border-destructive/40 p-4 text-sm text-destructive"
      >
        Could not load {label}: {detail}
      </p>
    );
  }
  return <>{children(query.data)}</>;
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <p className="py-8 text-center text-sm text-muted-foreground">{children}</p>;
}
