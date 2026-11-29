import { SEVERITIES, type Severity } from '@vulnfleet/shared';
import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router';

/** Filters, page, and sort of a list, kept in the URL so views can be shared and reloaded. */
export interface ListParams {
  clusterId?: string;
  /** '' = cluster-scoped reports. */
  namespace?: string;
  severity: Severity[];
  fixable?: 'true' | 'false';
  q?: string;
  page: number;
  sort?: string;
}

const isSeverity = (value: string): value is Severity =>
  (SEVERITIES as readonly string[]).includes(value);

export function useListParams() {
  const [search, setSearch] = useSearchParams();

  const params = useMemo<ListParams>(() => {
    const fixable = search.get('fixable');
    const page = Number(search.get('page') ?? '1');
    const result: ListParams = {
      severity: (search.get('severity') ?? '').split(',').filter(isSeverity),
      page: Number.isInteger(page) && page > 0 ? page : 1,
    };
    const clusterId = search.get('clusterId');
    if (clusterId) result.clusterId = clusterId;
    if (search.has('namespace')) result.namespace = search.get('namespace') ?? '';
    if (fixable === 'true' || fixable === 'false') result.fixable = fixable;
    const q = search.get('q');
    if (q) result.q = q;
    const sort = search.get('sort');
    if (sort) result.sort = sort;
    return result;
  }, [search]);

  /** Sets or clears values; any change other than the page goes back to page 1. */
  const update = useCallback(
    (
      changes: Partial<
        Record<
          'clusterId' | 'namespace' | 'severity' | 'fixable' | 'q' | 'page' | 'sort',
          string | undefined
        >
      >,
    ) => {
      setSearch((current) => {
        const next = new URLSearchParams(current);
        for (const [key, value] of Object.entries(changes)) {
          if (value === undefined) next.delete(key);
          else next.set(key, value);
        }
        if (!('page' in changes)) next.delete('page');
        return next;
      });
    },
    [setSearch],
  );

  return { params, update };
}
