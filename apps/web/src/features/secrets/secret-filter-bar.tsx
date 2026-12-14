import { useState, type SyntheticEvent } from 'react';
import type { Severity } from '@vulnfleet/shared';
import { useFilterOptions } from '@/features/dashboard/queries';
import { namespaceLabel } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';
import { cn } from '@/lib/utils';
import { useSecretFilterOptions } from './queries';
import { SECRET_SEVERITIES } from './severity';
import { useSecretParams } from './use-secret-params';

const control =
  'h-9 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

/** Filters of the exposed secrets lists. Values live in the URL. */
export function SecretFilterBar({
  searchPlaceholder,
  secretFilters = true,
}: {
  searchPlaceholder: string;
  /** Severity, category, and rule filters (the secrets list only). */
  secretFilters?: boolean;
}) {
  const { params, update } = useSecretParams();
  const options = useFilterOptions();
  const secretOptions = useSecretFilterOptions({
    clusterId: params.clusterId,
    namespace: params.namespace,
  });
  const [text, setText] = useState(params.q ?? '');

  const clusters = options.data?.clusters ?? [];
  // Exposed secret reports are namespaced: there is no cluster-scoped entry.
  const namespaces = [
    ...new Set(
      (options.data?.namespaces ?? [])
        .filter(
          (n) => n.namespace !== '' && (!params.clusterId || n.clusterId === params.clusterId),
        )
        .map((n) => n.namespace),
    ),
  ].sort();
  const categories = [...(secretOptions.data?.categories ?? [])];
  if (params.category && !categories.includes(params.category)) categories.push(params.category);
  const rules = [...(secretOptions.data?.rules ?? [])];
  if (params.ruleId && !rules.some((rule) => rule.ruleId === params.ruleId)) {
    rules.push({ ruleId: params.ruleId, title: params.ruleId });
  }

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
    [
      params.clusterId,
      params.namespace,
      params.q,
      params.category,
      params.ruleId,
      params.imageId,
    ].some((value) => value !== undefined) || params.severity.length > 0;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <form onSubmit={onSearch} role="search" className="flex min-w-64 flex-1 gap-2">
          <label className="sr-only" htmlFor="secret-q">
            Search
          </label>
          <input
            id="secret-q"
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
            value={params.namespace ?? ''}
            onChange={(event) => {
              update({ namespace: event.target.value || undefined });
            }}
          >
            <option value="">All namespaces</option>
            {namespaces.map((namespace) => (
              <option key={namespace} value={namespace}>
                {namespaceLabel(namespace)}
              </option>
            ))}
          </select>
        </label>
        {secretFilters && (
          <>
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Category
              <select
                className={control}
                value={params.category ?? ''}
                onChange={(event) => {
                  update({ category: event.target.value || undefined });
                }}
              >
                <option value="">Any category</option>
                {categories.map((category) => (
                  <option key={category} value={category}>
                    {category}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Rule
              <select
                className={cn(control, 'max-w-64')}
                value={params.ruleId ?? ''}
                onChange={(event) => {
                  update({ ruleId: event.target.value || undefined });
                }}
              >
                <option value="">Any rule</option>
                {rules.map((rule) => (
                  <option key={rule.ruleId} value={rule.ruleId}>
                    {rule.title}
                  </option>
                ))}
              </select>
            </label>
          </>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Severity">
        {secretFilters &&
          SECRET_SEVERITIES.map((severity) => {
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
                category: undefined,
                ruleId: undefined,
                imageId: undefined,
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
