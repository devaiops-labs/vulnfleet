import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  auditEventListSchema,
  clusterListSchema,
  clusterSchema,
  connectionTestSchema,
  grantSchema,
  groupDetailSchema,
  groupListSchema,
  groupSchema,
  syncRunListSchema,
  userAccessSchema,
  type CreateClusterInput,
  type CreateGrantInput,
  type CreateGroupInput,
  type UpdateClusterInput,
  type UpdateGroupInput,
} from '@vulnfleet/shared';
import { fetchJson, sendJson, toQueryString } from '@/lib/api';

const enc = encodeURIComponent;

// ─── Groups ─────────────────────────────────────────────────────

export function useGroups(params: { search?: string; page: number }) {
  return useQuery({
    queryKey: ['admin', 'groups', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/admin/groups${toQueryString({ search: params.search || undefined, page: params.page, pageSize: 50 })}`,
        groupListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

export function useGroup(id: string) {
  return useQuery({
    queryKey: ['admin', 'groups', 'detail', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/admin/groups/${enc(id)}`, groupDetailSchema, { signal }),
  });
}

export function useUserAccess(id: string | null) {
  return useQuery({
    queryKey: ['admin', 'users', 'access', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/admin/users/${enc(id ?? '')}/access`, userAccessSchema, { signal }),
    enabled: id !== null,
  });
}

/** Invalidates everything under "admin" (groups, users, access) after a change. */
function useAdminMutation<TVariables, TResult>(fn: (variables: TVariables) => Promise<TResult>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => client.invalidateQueries({ queryKey: ['admin'] }),
  });
}

export const useCreateGroup = () =>
  useAdminMutation((input: CreateGroupInput) =>
    sendJson('POST', '/api/v1/admin/groups', input, groupSchema),
  );
export const useUpdateGroup = () =>
  useAdminMutation(({ id, input }: { id: string; input: UpdateGroupInput }) =>
    sendJson('PATCH', `/api/v1/admin/groups/${enc(id)}`, input, groupSchema),
  );
export const useDeleteGroup = () =>
  useAdminMutation((id: string) => sendJson('DELETE', `/api/v1/admin/groups/${enc(id)}`));
export const useAddMember = () =>
  useAdminMutation(({ groupId, userId }: { groupId: string; userId: string }) =>
    sendJson('PUT', `/api/v1/admin/groups/${enc(groupId)}/members/${enc(userId)}`),
  );
export const useRemoveMember = () =>
  useAdminMutation(({ groupId, userId }: { groupId: string; userId: string }) =>
    sendJson('DELETE', `/api/v1/admin/groups/${enc(groupId)}/members/${enc(userId)}`),
  );
export const useAddGrant = () =>
  useAdminMutation(({ groupId, input }: { groupId: string; input: CreateGrantInput }) =>
    sendJson('POST', `/api/v1/admin/groups/${enc(groupId)}/grants`, input, grantSchema),
  );
export const useRemoveGrant = () =>
  useAdminMutation(({ groupId, grantId }: { groupId: string; grantId: string }) =>
    sendJson('DELETE', `/api/v1/admin/groups/${enc(groupId)}/grants/${enc(grantId)}`),
  );

// ─── Clusters ───────────────────────────────────────────────────

export function useAdminClusters(params: { q?: string; page: number; pageSize?: number }) {
  return useQuery({
    queryKey: ['admin', 'clusters', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/admin/clusters${toQueryString({ q: params.q || undefined, page: params.page, pageSize: params.pageSize ?? 50 })}`,
        clusterListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });
}

export function useAdminCluster(id: string) {
  return useQuery({
    queryKey: ['admin', 'clusters', 'detail', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/admin/clusters/${enc(id)}`, clusterSchema, { signal }),
    refetchInterval: 10_000,
  });
}

export function useSyncRuns(id: string) {
  return useQuery({
    queryKey: ['admin', 'clusters', 'sync-runs', id],
    queryFn: ({ signal }) =>
      fetchJson(`/api/v1/admin/clusters/${enc(id)}/sync-runs?pageSize=10`, syncRunListSchema, {
        signal,
      }),
    refetchInterval: 10_000,
  });
}

/** Polls a connection test until the collector finishes it. */
export function useConnectionTest(clusterId: string, testId: string | null) {
  return useQuery({
    queryKey: ['admin', 'clusters', 'connection-test', clusterId, testId],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/admin/clusters/${enc(clusterId)}/connection-tests/${enc(testId ?? '')}`,
        connectionTestSchema,
        { signal },
      ),
    enabled: testId !== null,
    refetchInterval: (query) =>
      query.state.data && ['SUCCEEDED', 'FAILED'].includes(query.state.data.status) ? false : 1_500,
  });
}

export const useCreateCluster = () =>
  useAdminMutation((input: CreateClusterInput) =>
    sendJson('POST', '/api/v1/admin/clusters', input, clusterSchema),
  );
export const useUpdateCluster = () =>
  useAdminMutation(({ id, input }: { id: string; input: UpdateClusterInput }) =>
    sendJson('PATCH', `/api/v1/admin/clusters/${enc(id)}`, input, clusterSchema),
  );
export const useReplaceToken = () =>
  useAdminMutation(({ id, token }: { id: string; token: string }) =>
    sendJson('PUT', `/api/v1/admin/clusters/${enc(id)}/token`, { token }, clusterSchema),
  );
export const useDeleteCluster = () =>
  useAdminMutation((id: string) => sendJson('DELETE', `/api/v1/admin/clusters/${enc(id)}`));
export const useRequestSync = () =>
  useAdminMutation((id: string) => sendJson('POST', `/api/v1/admin/clusters/${enc(id)}/sync`));
export const useTestConnection = () =>
  useAdminMutation((id: string) =>
    sendJson(
      'POST',
      `/api/v1/admin/clusters/${enc(id)}/connection-tests`,
      undefined,
      connectionTestSchema,
    ),
  );

// ─── Audit ──────────────────────────────────────────────────────

export interface AuditParams {
  page: number;
  action?: string;
  actor?: string;
}

export function useAuditEvents(params: AuditParams) {
  return useQuery({
    queryKey: ['admin', 'audit', params],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/admin/audit-events${toQueryString({ page: params.page, pageSize: 50, action: params.action || undefined, actor: params.actor || undefined })}`,
        auditEventListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}
