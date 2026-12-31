import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  clusterDashboardSchema,
  filterOptionsSchema,
  findingListSchema,
  imageListSchema,
  imageListTotalsSchema,
  imageSummarySchema,
  overviewSchema,
  trendSchema,
  vulnerabilityDetailSchema,
  vulnerabilityListSchema,
  vulnerabilityListTotalsSchema,
} from '@vulnfleet/shared';
import { fetchJson, toQueryString } from '@/lib/api';
import type { ListParams } from './use-list-params';

const listQuery = (params: ListParams, extra: Record<string, string | undefined> = {}) =>
  toQueryString({
    clusterId: params.clusterId,
    namespace: params.namespace,
    severity: params.severity,
    fixable: params.fixable,
    q: params.q,
    page: params.page,
    sort: params.sort,
    ...extra,
  });

/** The filters of a list without its page and sort: what its counters depend on. */
function filterOf(params: ListParams) {
  return {
    clusterId: params.clusterId,
    namespace: params.namespace,
    severity: params.severity,
    fixable: params.fixable,
    q: params.q,
  };
}

/**
 * Counters of every vulnerability matching the filters. Turning pages or sorting does not
 * refetch them; while new filters load, the previous numbers stay on screen.
 */
export function useVulnerabilityTotals(params: ListParams) {
  const filter = filterOf(params);
  return useQuery({
    queryKey: ['vulnerabilities', 'totals', filter],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/vulnerabilities/totals${toQueryString(filter)}`,
        vulnerabilityListTotalsSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** Counters of every image matching the filters and the vulnerabilities they carry. */
export function useImageTotals(params: ListParams) {
  const filter = filterOf(params);
  return useQuery({
    queryKey: ['images', 'totals', filter],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/images/totals${toQueryString(filter)}`, imageListTotalsSchema, {
        signal,
      }),
    placeholderData: keepPreviousData,
  });
}

/** The whole fleet in scope, or one cluster with clusterId. */
export function useOverview(clusterId?: string) {
  return useQuery({
    queryKey: ['overview', clusterId ?? null],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/overview${toQueryString({ clusterId })}`, overviewSchema, { signal }),
  });
}

export function useClusterDashboard(id: string) {
  return useQuery({
    queryKey: ['cluster', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/clusters/${encodeURIComponent(id)}`, clusterDashboardSchema, { signal }),
  });
}

export function useTrend(params: { clusterId?: string; namespace?: string; days: number }) {
  return useQuery({
    queryKey: ['trend', params],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/trends${toQueryString(params)}`, trendSchema, { signal }),
  });
}

export function useFilterOptions() {
  return useQuery({
    queryKey: ['filter-options'],
    queryFn: ({ signal }) => fetchJson('/api/v1/filter-options', filterOptionsSchema, { signal }),
    staleTime: 60_000,
  });
}

export function useFindings(params: ListParams, extra: Record<string, string | undefined> = {}) {
  return useQuery({
    queryKey: ['findings', params, extra],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/findings${listQuery(params, extra)}`, findingListSchema, { signal }),
    placeholderData: keepPreviousData,
  });
}

export function useVulnerabilities(params: ListParams) {
  return useQuery({
    queryKey: ['vulnerabilities', params],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/vulnerabilities${listQuery(params)}`, vulnerabilityListSchema, { signal }),
    placeholderData: keepPreviousData,
  });
}

export function useVulnerability(id: string) {
  return useQuery({
    queryKey: ['vulnerability', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/vulnerabilities/${encodeURIComponent(id)}`, vulnerabilityDetailSchema, {
        signal,
      }),
  });
}

export function useTopImages(limit = 5, clusterId?: string) {
  return useQuery({
    queryKey: ['images', 'top', limit, clusterId ?? null],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/images${toQueryString({ pageSize: limit, sort: '-severity', clusterId })}`,
        imageListSchema,
        {
          signal,
        },
      ),
  });
}

export function useImages(params: ListParams) {
  return useQuery({
    queryKey: ['images', params],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/images${listQuery(params)}`, imageListSchema, { signal }),
    placeholderData: keepPreviousData,
  });
}

/**
 * Image names to suggest while typing: each image without its tag (every tag) and, once
 * something is typed, with it.
 */
export function useImageSuggestions(q: string, clusterId?: string): string[] {
  const images = useQuery({
    queryKey: ['images', 'suggestions', q, clusterId ?? null],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/images${toQueryString({ pageSize: 20, q: q || undefined, clusterId })}`,
        imageListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
  const names = new Set<string>();
  for (const { registry, repository, tag } of images.data?.items ?? []) {
    const name = registry ? `${registry}/${repository}` : repository;
    names.add(name);
    if (q && tag) names.add(`${name}:${tag}`);
  }
  return [...names].sort();
}

/** One image in scope; 404 (ApiError) when it does not exist or is outside the scope. */
export function useImage(id: string | undefined) {
  return useQuery({
    queryKey: ['image', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/images/${encodeURIComponent(id ?? '')}`, imageSummarySchema, { signal }),
    enabled: id !== undefined,
    retry: false,
  });
}
