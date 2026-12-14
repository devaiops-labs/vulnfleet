import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  secretFilterOptionsSchema,
  secretFindingListSchema,
  secretFindingTotalsSchema,
  secretImageListSchema,
  secretImageSchema,
  secretOverviewSchema,
  secretStatusResponseSchema,
} from '@vulnfleet/shared';
import { fetchJson, toQueryString } from '@/lib/api';
import type { SecretParams } from './use-secret-params';

interface Location {
  clusterId?: string | undefined;
  namespace?: string | undefined;
}

const locationQuery = (location: Location) =>
  toQueryString({ clusterId: location.clusterId, namespace: location.namespace });

/** Whether exposed secrets are enabled, and their state in each cluster in scope. */
export function useSecretStatus() {
  return useQuery({
    queryKey: ['secrets', 'status'],
    queryFn: ({ signal }) =>
      fetchJson('/api/v1/secrets/status', secretStatusResponseSchema, { signal }),
    staleTime: 60_000,
  });
}

export function useSecretOverview(location: Location) {
  return useQuery({
    queryKey: ['secrets', 'overview', location],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/secrets/overview${locationQuery(location)}`, secretOverviewSchema, {
        signal,
      }),
    placeholderData: keepPreviousData,
  });
}

/** Categories and rules that occur in scope, for the filters. */
export function useSecretFilterOptions(location: Location) {
  return useQuery({
    queryKey: ['secrets', 'filter-options', location],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/secrets/filter-options${locationQuery(location)}`,
        secretFilterOptionsSchema,
        { signal },
      ),
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}

/** The filters of the list, without page and sort: what its counters depend on. */
function filterOf(params: SecretParams) {
  return {
    clusterId: params.clusterId,
    namespace: params.namespace,
    severity: params.severity.length > 0 ? params.severity.join(',') : undefined,
    category: params.category,
    ruleId: params.ruleId,
    q: params.q,
    imageId: params.imageId,
  };
}

/** Query string of the exposed secrets list (also used by its CSV export). */
export function secretQuery(
  params: SecretParams,
  extra: Record<string, string | number | undefined> = {},
): string {
  return toQueryString({ ...filterOf(params), sort: params.sort, ...extra });
}

export function useSecretFindings(params: SecretParams, imageId?: string) {
  return useQuery({
    queryKey: ['secrets', 'findings', params, imageId ?? null],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/secrets/findings${secretQuery(imageId ? { ...params, imageId } : params, { page: params.page })}`,
        secretFindingListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** Counters of every exposed secret matching the filters (not one page). */
export function useSecretTotals(params: SecretParams) {
  const filter = filterOf(params);
  return useQuery({
    queryKey: ['secrets', 'totals', filter],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/secrets/findings/totals${toQueryString(filter)}`,
        secretFindingTotalsSchema,
        {
          signal,
        },
      ),
    placeholderData: keepPreviousData,
  });
}

export function useSecretImages(params: SecretParams) {
  return useQuery({
    queryKey: ['secrets', 'images', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/secrets/images${toQueryString({
          clusterId: params.clusterId,
          namespace: params.namespace,
          q: params.q,
          page: params.page,
          sort: params.sort,
        })}`,
        secretImageListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** The exposed secrets summary of one image; 404 (ApiError) when no report scanned it. */
export function useSecretImage(id: string, enabled = true) {
  return useQuery({
    queryKey: ['secrets', 'image', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/secrets/images/${encodeURIComponent(id)}`, secretImageSchema, {
        signal,
      }),
    enabled,
    retry: false,
  });
}
