import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router';

/** Filters, page, and sort of an SBOM list, kept in the URL. */
export interface SbomParams {
  clusterId?: string;
  /** '' = cluster-scoped reports. */
  namespace?: string;
  q?: string;
  type?: string;
  ecosystem?: string;
  license?: string;
  vulnerable?: 'true' | 'false';
  page: number;
  sort?: string;
}

export type SbomParamKey = Exclude<keyof SbomParams, 'page'> | 'page';

const TEXT_KEYS = ['clusterId', 'q', 'type', 'ecosystem', 'license', 'sort'] as const;

export function useSbomParams() {
  const [search, setSearch] = useSearchParams();
  const params = useMemo<SbomParams>(() => {
    const page = Number(search.get('page') ?? '1');
    const result: SbomParams = { page: Number.isInteger(page) && page > 0 ? page : 1 };
    for (const key of TEXT_KEYS) {
      const value = search.get(key);
      if (value) result[key] = value;
    }
    if (search.has('namespace')) result.namespace = search.get('namespace') ?? '';
    const vulnerable = search.get('vulnerable');
    if (vulnerable === 'true' || vulnerable === 'false') result.vulnerable = vulnerable;
    return result;
  }, [search]);

  /** Sets or clears values; any change other than the page goes back to page 1. */
  const update = useCallback(
    (changes: Partial<Record<SbomParamKey, string | undefined>>) => {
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
