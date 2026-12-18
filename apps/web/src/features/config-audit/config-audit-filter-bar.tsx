import { useState, type SyntheticEvent } from 'react';
import type { Severity } from '@vulnfleet/shared';
import { useFilterOptions } from '@/features/dashboard/queries';
import { namespaceLabel } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';
import { cn } from '@/lib/utils';
import { useConfigAuditFilterOptions } from './queries';
import { CONFIG_AUDIT_SEVERITIES } from './severity';
import { useConfigAuditParams } from './use-config-audit-params';

const control =
  'h-9 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

/** "*" stands for "every namespace" in the select; '' is the cluster-scoped resources. */
const ALL = '*';

/** Filters of the config audit lists. Values live in the URL. */
export function ConfigAuditFilterBar({
  searchPlaceholder,
  checkFilters = true,
}: {
  searchPlaceholder: string;
  /** Severity, category, and check filters (the failed checks list only). */
  checkFilters?: boolean;
}) {
  const { params, update } = useConfigAuditParams();
  const options = useFilterOptions();
  const auditOptions = useConfigAuditFilterOptions({
    clusterId: params.clusterId,
    namespace: params.namespace,
  });
  const [text, setText] = useState(params.q ?? '');

  const clusters = options.data?.clusters ?? [];
  const namespaces = [
    ...new Set((auditOptions.data?.namespaces ?? []).map((entry) => entry.namespace)),
  ].sort();
  if (params.namespace !== undefined && !namespaces.includes(params.namespace)) {
    namespaces.push(params.namespace);
  }
  const kinds = [...(auditOptions.data?.kinds ?? [])];
  if (params.kind && !kinds.includes(params.kind)) kinds.push(params.kind);
  const categories = [...(auditOptions.data?.categories ?? [])];
  if (params.category && !categories.includes(params.category)) categories.push(params.category);
  const checks = [...(auditOptions.data?.checks ?? [])];
  if (params.checkId && !checks.some((check) => check.checkId === params.checkId)) {
    checks.push({ checkId: params.checkId, title: params.checkId });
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
      params.kind,
      params.category,
      params.checkId,
      params.resourceId,
    ].some((value) => value !== undefined) || params.severity.length > 0;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <form onSubmit={onSearch} role="search" className="flex min-w-64 flex-1 gap-2">
          <label className="sr-only" htmlFor="config-audit-q">
            Search
          </label>
          <input
            id="config-audit-q"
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
            value={params.namespace ?? ALL}
            onChange={(event) => {
              const value = event.target.value;
              update({ namespace: value === ALL ? undefined : value });
            }}
          >
            <option value={ALL}>All namespaces</option>
            {namespaces.map((namespace) => (
              <option key={namespace} value={namespace}>
                {namespaceLabel(namespace)}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Kind
          <select
            className={control}
            value={params.kind ?? ''}
            onChange={(event) => {
              update({ kind: event.target.value || undefined });
            }}
          >
            <option value="">Any kind</option>
            {kinds.map((kind) => (
              <option key={kind} value={kind}>
                {kind}
              </option>
            ))}
          </select>
        </label>
        {checkFilters && (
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
              Check
              <select
                className={cn(control, 'max-w-64')}
                value={params.checkId ?? ''}
                onChange={(event) => {
                  update({ checkId: event.target.value || undefined });
                }}
              >
                <option value="">Any check</option>
                {checks.map((check) => (
                  <option key={check.checkId} value={check.checkId}>
                    {check.checkId} · {check.title}
                  </option>
                ))}
              </select>
            </label>
          </>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Severity">
        {checkFilters &&
          CONFIG_AUDIT_SEVERITIES.map((severity) => {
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
                kind: undefined,
                category: undefined,
                checkId: undefined,
                resourceId: undefined,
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
