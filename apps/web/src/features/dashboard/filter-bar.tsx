import { useState, type SyntheticEvent } from 'react';
import { namespaceLabel } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL, type Severity } from '@/lib/severity';
import { cn } from '@/lib/utils';
import { useCountedSeverities } from '@/features/settings/queries';
import { useFilterOptions } from './queries';
import { useListParams } from './use-list-params';

const control =
  'h-9 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

/** All filters in one row above the results. Values live in the URL. */
export function FilterBar({
  searchPlaceholder,
  showFixable = true,
}: {
  searchPlaceholder: string;
  showFixable?: boolean;
}) {
  const { params, update } = useListParams();
  const options = useFilterOptions();
  // Only counted severities can match anything (docs/adr/0015).
  const counted = useCountedSeverities();
  const [text, setText] = useState(params.q ?? '');

  const clusters = options.data?.clusters ?? [];
  const namespaces = [
    ...new Set(
      (options.data?.namespaces ?? [])
        .filter((n) => !params.clusterId || n.clusterId === params.clusterId)
        .map((n) => n.namespace),
    ),
  ].sort();

  const onSearch = (event: SyntheticEvent) => {
    event.preventDefault();
    update({ q: text.trim() || undefined });
  };

  const toggleSeverity = (severity: Severity) => {
    const selected = params.severity.includes(severity)
      ? params.severity.filter((s) => s !== severity)
      : [...params.severity, severity];
    update({ severity: selected.length ? selected.join(',') : undefined });
  };

  const hasFilters =
    params.clusterId !== undefined ||
    params.namespace !== undefined ||
    params.severity.length > 0 ||
    params.fixable !== undefined ||
    params.q !== undefined;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <form onSubmit={onSearch} role="search" className="flex min-w-64 flex-1 gap-2">
          <label className="sr-only" htmlFor="filter-q">
            Search
          </label>
          <input
            id="filter-q"
            type="search"
            value={text}
            maxLength={200}
            placeholder={searchPlaceholder}
            onChange={(event) => {
              setText(event.target.value);
            }}
            className={cn(control, 'flex-1')}
          />
          <button type="submit" className={cn(control, 'px-3 font-medium')}>
            Search
          </button>
        </form>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Cluster
          <select
            className={control}
            value={params.clusterId ?? ''}
            onChange={(event) => {
              update({ clusterId: event.target.value || undefined, namespace: undefined });
            }}
          >
            <option value="">All clusters</option>
            {clusters.map((cluster) => (
              <option key={cluster.id} value={cluster.id}>
                {cluster.displayName}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Namespace
          <select
            className={control}
            value={params.namespace === undefined ? '*' : params.namespace}
            onChange={(event) => {
              update({ namespace: event.target.value === '*' ? undefined : event.target.value });
            }}
          >
            <option value="*">All namespaces</option>
            {namespaces.map((namespace) => (
              <option key={namespace} value={namespace}>
                {namespaceLabel(namespace)}
              </option>
            ))}
          </select>
        </label>
        {showFixable && (
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Fix
            <select
              className={control}
              value={params.fixable ?? ''}
              onChange={(event) => {
                update({ fixable: event.target.value || undefined });
              }}
            >
              <option value="">Any</option>
              <option value="true">Fix available</option>
              <option value="false">No fix yet</option>
            </select>
          </label>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Severity">
        {counted.map((severity) => {
          const pressed = params.severity.includes(severity);
          return (
            <button
              key={severity}
              type="button"
              aria-pressed={pressed}
              onClick={() => {
                toggleSeverity(severity);
              }}
              className={cn(
                'inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-xs',
                pressed ? 'border-foreground bg-accent font-medium' : 'text-muted-foreground',
              )}
            >
              <span
                data-severity-mark
                aria-hidden
                className="size-2 rounded-sm"
                style={{ backgroundColor: SEVERITY_COLOR[severity] }}
              />
              {SEVERITY_LABEL[severity]}
            </button>
          );
        })}
        {hasFilters && (
          <button
            type="button"
            className="ml-2 text-xs text-muted-foreground underline-offset-2 hover:underline"
            onClick={() => {
              setText('');
              update({
                clusterId: undefined,
                namespace: undefined,
                severity: undefined,
                fixable: undefined,
                q: undefined,
              });
            }}
          >
            Clear filters
          </button>
        )}
      </div>
    </div>
  );
}
