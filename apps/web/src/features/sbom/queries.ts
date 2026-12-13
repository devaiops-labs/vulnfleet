import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  sbomComponentListSchema,
  sbomImageListSchema,
  sbomImageSchema,
  sbomOverviewSchema,
  sbomStatusResponseSchema,
} from '@vulnfleet/shared';
import { fetchJson, toQueryString } from '@/lib/api';
import type { SbomParams } from './use-sbom-params';

/** Whether SBOM is enabled, and the SBOM state of each cluster in scope. */
export function useSbomStatus() {
  return useQuery({
    queryKey: ['sbom', 'status'],
    queryFn: ({ signal }) => fetchJson('/api/v1/sbom/status', sbomStatusResponseSchema, { signal }),
    staleTime: 60_000,
  });
}

export function useSbomOverview(filter: {
  clusterId?: string | undefined;
  namespace?: string | undefined;
}) {
  return useQuery({
    queryKey: ['sbom', 'overview', filter],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/sbom/overview${toQueryString(filter)}`, sbomOverviewSchema, { signal }),
    placeholderData: keepPreviousData,
  });
}

/** Query string of a components list (also used by its CSV export). */
export function componentQuery(
  params: SbomParams,
  extra: Record<string, string | number | undefined> = {},
): string {
  return toQueryString({
    clusterId: params.clusterId,
    namespace: params.namespace,
    q: params.q,
    type: params.type,
    ecosystem: params.ecosystem,
    license: params.license,
    vulnerable: params.vulnerable,
    sort: params.sort,
    ...extra,
  });
}

export function useSbomComponents(params: SbomParams, imageId?: string) {
  return useQuery({
    queryKey: ['sbom', 'components', params, imageId ?? null],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/sbom/components${componentQuery(params, { page: params.page, imageId })}`,
        sbomComponentListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

export function useSbomImages(params: SbomParams) {
  return useQuery({
    queryKey: ['sbom', 'images', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/sbom/images${toQueryString({
          clusterId: params.clusterId,
          namespace: params.namespace,
          q: params.q,
          page: params.page,
          sort: params.sort,
        })}`,
        sbomImageListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** The SBOM of one image; 404 (ApiError) when there is none in scope. */
export function useSbomImage(id: string, enabled = true) {
  return useQuery({
    queryKey: ['sbom', 'image', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/sbom/images/${encodeURIComponent(id)}`, sbomImageSchema, { signal }),
    enabled,
    retry: false,
  });
}

export const cycloneDxHref = (imageId: string) =>
  `/api/v1/sbom/images/${encodeURIComponent(imageId)}/cyclonedx.json`;
