import { NO_LICENSE } from '@vulnfleet/shared';
import { useState, type SyntheticEvent } from 'react';
import { useFilterOptions } from '@/features/dashboard/queries';
import { namespaceLabel } from '@/lib/format';
import { cn } from '@/lib/utils';
import { useSbomOverview } from './queries';
import { useSbomParams } from './use-sbom-params';

const control =
  'h-9 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

/** Filters of the SBOM lists. Values live in the URL. */
export function SbomFilterBar({
  searchPlaceholder,
  componentFilters = true,
  showLocation = true,
}: {
  searchPlaceholder: string;
  /** Type, license, and vulnerability filters (components only). */
  componentFilters?: boolean;
  showLocation?: boolean;
}) {
  const { params, update } = useSbomParams();
  const options = useFilterOptions();
  const overview = useSbomOverview({ clusterId: params.clusterId, namespace: params.namespace });
  const [text, setText] = useState(params.q ?? '');

  const clusters = options.data?.clusters ?? [];
  const namespaces = [
    ...new Set(
      (options.data?.namespaces ?? [])
        .filter((n) => !params.clusterId || n.clusterId === params.clusterId)
        .map((n) => n.namespace),
    ),
  ].sort();
  const types = overview.data?.byType.map((entry) => entry.type) ?? [];
  const licenses = overview.data?.byLicense.map((entry) => entry.license) ?? [];
  if (params.type && !types.includes(params.type)) types.push(params.type);
  if (params.license && params.license !== NO_LICENSE && !licenses.includes(params.license)) {
    licenses.push(params.license);
  }

  const onSearch = (event: SyntheticEvent) => {
    event.preventDefault();
    update({ q: text.trim() || undefined });
  };
  const hasFilters = [
    params.clusterId,
    params.namespace,
    params.q,
    params.type,
    params.ecosystem,
    params.license,
    params.vulnerable,
  ].some((value) => value !== undefined);

  return (
    <div className="flex flex-wrap items-end gap-3">
      <form onSubmit={onSearch} role="search" className="flex min-w-64 flex-1 gap-2">
        <label className="sr-only" htmlFor="sbom-q">
          Search
        </label>
        <input
          id="sbom-q"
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
      {showLocation && (
        <>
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
        </>
      )}
      {componentFilters && (
        <>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Type
            <select
              className={control}
              value={params.type ?? ''}
              onChange={(event) => {
                update({ type: event.target.value || undefined });
              }}
            >
              <option value="">Any type</option>
              {types.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            License
            <select
              className={cn(control, 'max-w-56')}
              value={params.license ?? ''}
              onChange={(event) => {
                update({ license: event.target.value || undefined });
              }}
            >
              <option value="">Any license</option>
              {licenses.map((license) => (
                <option key={license} value={license}>
                  {license}
                </option>
              ))}
              <option value={NO_LICENSE}>No license</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Vulnerabilities
            <select
              className={control}
              value={params.vulnerable ?? ''}
              onChange={(event) => {
                update({ vulnerable: event.target.value || undefined });
              }}
            >
              <option value="">Any</option>
              <option value="true">With vulnerabilities</option>
              <option value="false">Without vulnerabilities</option>
            </select>
          </label>
        </>
      )}
      {hasFilters && (
        <button
          type="button"
          className="h-9 text-xs text-muted-foreground underline-offset-2 hover:underline"
          onClick={() => {
            setText('');
            update({
              clusterId: undefined,
              namespace: undefined,
              q: undefined,
              type: undefined,
              ecosystem: undefined,
              license: undefined,
              vulnerable: undefined,
            });
          }}
        >
          Clear filters
        </button>
      )}
    </div>
  );
}
