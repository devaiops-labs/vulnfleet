import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  configAuditFilterOptionsSchema,
  configAuditFindingListSchema,
  configAuditFindingTotalsSchema,
  configAuditOverviewSchema,
  configAuditResourceListSchema,
  configAuditResourceSchema,
  configAuditStatusResponseSchema,
} from '@vulnfleet/shared';
import { fetchJson, toQueryString } from '@/lib/api';
import type { ConfigAuditParams } from './use-config-audit-params';

interface Location {
  clusterId?: string | undefined;
  namespace?: string | undefined;
}

const locationQuery = (location: Location) =>
  toQueryString({ clusterId: location.clusterId, namespace: location.namespace });

/** Whether config audit is enabled, and its state in each cluster in scope. */
export function useConfigAuditStatus() {
  return useQuery({
    queryKey: ['config-audit', 'status'],
    queryFn: ({ signal }) =>
      fetchJson('/api/v1/config-audit/status', configAuditStatusResponseSchema, { signal }),
    staleTime: 60_000,
  });
}

export function useConfigAuditOverview(location: Location) {
  return useQuery({
    queryKey: ['config-audit', 'overview', location],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/config-audit/overview${locationQuery(location)}`,
        configAuditOverviewSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** Categories, checks, kinds, and namespaces that occur in scope, for the filters. */
export function useConfigAuditFilterOptions(location: Location) {
  return useQuery({
    queryKey: ['config-audit', 'filter-options', location],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/config-audit/filter-options${locationQuery(location)}`,
        configAuditFilterOptionsSchema,
        { signal },
      ),
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}

/** The filters of the list, without page and sort: what its counters depend on. */
function filterOf(params: ConfigAuditParams) {
  return {
    clusterId: params.clusterId,
    namespace: params.namespace,
    severity: params.severity.length > 0 ? params.severity.join(',') : undefined,
    category: params.category,
    checkId: params.checkId,
    kind: params.kind,
    resourceId: params.resourceId,
    q: params.q,
  };
}

/** Query string of the failed checks list (also used by its CSV export). */
export function configAuditQuery(
  params: ConfigAuditParams,
  extra: Record<string, string | number | undefined> = {},
): string {
  return toQueryString({ ...filterOf(params), sort: params.sort, ...extra });
}

export function useConfigAuditFindings(params: ConfigAuditParams) {
  return useQuery({
    queryKey: ['config-audit', 'findings', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/config-audit/findings${configAuditQuery(params, { page: params.page })}`,
        configAuditFindingListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** Counters of every failed check matching the filters (not one page). */
export function useConfigAuditTotals(params: ConfigAuditParams) {
  const filter = filterOf(params);
  return useQuery({
    queryKey: ['config-audit', 'totals', filter],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/config-audit/findings/totals${toQueryString(filter)}`,
        configAuditFindingTotalsSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

export function useConfigAuditResources(params: ConfigAuditParams) {
  return useQuery({
    queryKey: ['config-audit', 'resources', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/config-audit/resources${toQueryString({
          clusterId: params.clusterId,
          namespace: params.namespace,
          kind: params.kind,
          failing: params.failing,
          q: params.q,
          page: params.page,
          sort: params.sort,
        })}`,
        configAuditResourceListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** One audited resource; 404 (ApiError) when it is not in scope. */
export function useConfigAuditResource(id: string | undefined) {
  return useQuery({
    queryKey: ['config-audit', 'resource', id],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/config-audit/resources/${encodeURIComponent(id ?? '')}`,
        configAuditResourceSchema,
        { signal },
      ),
    enabled: Boolean(id),
    retry: false,
  });
}
