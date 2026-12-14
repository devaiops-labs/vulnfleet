import { SEVERITIES, type Severity } from '@vulnfleet/shared';
import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router';

/** Filters, page, and sort of an exposed secrets list, kept in the URL. */
export interface SecretParams {
  clusterId?: string;
  namespace?: string;
  severity: Severity[];
  category?: string;
  ruleId?: string;
  /** One image (from the image page). */
  imageId?: string;
  q?: string;
  page: number;
  sort?: string;
}

export type SecretParamKey =
  | 'clusterId'
  | 'namespace'
  | 'severity'
  | 'category'
  | 'ruleId'
  | 'imageId'
  | 'q'
  | 'page'
  | 'sort';

const TEXT_KEYS = ['clusterId', 'category', 'ruleId', 'imageId', 'q', 'sort'] as const;

const isSeverity = (value: string): value is Severity =>
  (SEVERITIES as readonly string[]).includes(value);

export function useSecretParams() {
  const [search, setSearch] = useSearchParams();
  const params = useMemo<SecretParams>(() => {
    const page = Number(search.get('page') ?? '1');
    const result: SecretParams = {
      severity: (search.get('severity') ?? '').split(',').filter(isSeverity),
      page: Number.isInteger(page) && page > 0 ? page : 1,
    };
    for (const key of TEXT_KEYS) {
      const value = search.get(key);
      if (value) result[key] = value;
    }
    const namespace = search.get('namespace');
    if (namespace) result.namespace = namespace;
    return result;
  }, [search]);

  /** Sets or clears values; any change other than the page goes back to page 1. */
  const update = useCallback(
    (changes: Partial<Record<SecretParamKey, string | undefined>>) => {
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
