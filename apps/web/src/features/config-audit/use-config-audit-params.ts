import { SEVERITIES, type Severity } from '@vulnfleet/shared';
import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router';

/** Filters, page, and sort of a config audit list, kept in the URL. */
export interface ConfigAuditParams {
  clusterId?: string;
  namespace?: string;
  severity: Severity[];
  category?: string;
  checkId?: string;
  kind?: string;
  /** One resource (from the Resources page). */
  resourceId?: string;
  /** Resources page: "true" with failed checks only, "false" passing only. */
  failing?: string;
  q?: string;
  page: number;
  sort?: string;
}

export type ConfigAuditParamKey =
  | 'clusterId'
  | 'namespace'
  | 'severity'
  | 'category'
  | 'checkId'
  | 'kind'
  | 'resourceId'
  | 'failing'
  | 'q'
  | 'page'
  | 'sort';

const TEXT_KEYS = [
  'clusterId',
  'category',
  'checkId',
  'kind',
  'resourceId',
  'failing',
  'q',
  'sort',
] as const;

const isSeverity = (value: string): value is Severity =>
  (SEVERITIES as readonly string[]).includes(value);

export function useConfigAuditParams() {
  const [search, setSearch] = useSearchParams();
  const params = useMemo<ConfigAuditParams>(() => {
    const page = Number(search.get('page') ?? '1');
    const result: ConfigAuditParams = {
      severity: (search.get('severity') ?? '').split(',').filter(isSeverity),
      page: Number.isInteger(page) && page > 0 ? page : 1,
    };
    for (const key of TEXT_KEYS) {
      const value = search.get(key);
      if (value) result[key] = value;
    }
    // '' is a valid namespace filter: the cluster-scoped resources.
    const namespace = search.get('namespace');
    if (namespace !== null) result.namespace = namespace;
    return result;
  }, [search]);

  /** Sets or clears values; any change other than the page goes back to page 1. */
  const update = useCallback(
    (changes: Partial<Record<ConfigAuditParamKey, string | undefined>>) => {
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
