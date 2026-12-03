import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  adminSsoSettingsSchema,
  adminVulnerabilitySettingsSchema,
  SEVERITIES,
  suppressionListSchema,
  ssoTestResultSchema,
  suppressionSchema,
  vulnerabilitySettingsSchema,
  type TestSsoConnectionInput,
  type UpdateSsoSettingsInput,
  type CreateSuppressionInput,
  type Severity,
  type SuppressionListQuery,
  type UpdateSuppressionInput,
} from '@vulnfleet/shared';
import { fetchJson, sendJson, toQueryString } from '@/lib/api';

const SETTINGS_KEY = ['settings', 'vulnerabilities'] as const;

/** Counted severities and the number of suppressions in force, for every signed-in user. */
export function useVulnerabilitySettings() {
  return useQuery({
    queryKey: SETTINGS_KEY,
    queryFn: ({ signal }) =>
      fetchJson('/api/v1/settings/vulnerabilities', vulnerabilitySettingsSchema, { signal }),
    staleTime: 60_000,
  });
}

/**
 * Severities the dashboard shows (docs/adr/0015). Every severity until the settings load,
 * so nothing is hidden by mistake; the API only returns counted findings anyway.
 */
export function useCountedSeverities(): readonly Severity[] {
  return useVulnerabilitySettings().data?.severities ?? SEVERITIES;
}

export function useAdminVulnerabilitySettings() {
  return useQuery({
    queryKey: ['admin', 'settings', 'vulnerabilities'],
    queryFn: ({ signal }) =>
      fetchJson('/api/v1/admin/settings/vulnerabilities', adminVulnerabilitySettingsSchema, {
        signal,
      }),
    // While the collector applies a change, check again every few seconds.
    refetchInterval: (query) => ((query.state.data?.pendingClusters ?? 0) > 0 ? 5_000 : false),
  });
}

/**
 * After any settings change, everything is refetched: admin views, the settings, and the
 * dashboard (whose numbers change once the collector applies the change, within seconds).
 */
function useSettingsMutation<TVariables, TResult>(fn: (variables: TVariables) => Promise<TResult>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => client.invalidateQueries(),
  });
}

export function useSaveSeverities() {
  return useSettingsMutation((severities: Severity[]) =>
    sendJson(
      'PUT',
      '/api/v1/admin/settings/vulnerabilities',
      { severities },
      adminVulnerabilitySettingsSchema,
    ),
  );
}

export function useSuppressions(query: SuppressionListQuery) {
  return useQuery({
    queryKey: ['admin', 'suppressions', query],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/admin/suppressions${toQueryString({ status: query.status, q: query.q || undefined })}`,
        suppressionListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

export function useCreateSuppression() {
  return useSettingsMutation((input: CreateSuppressionInput) =>
    sendJson('POST', '/api/v1/admin/suppressions', input, suppressionSchema),
  );
}

export function useUpdateSuppression() {
  return useSettingsMutation(({ id, ...input }: UpdateSuppressionInput & { id: string }) =>
    sendJson(
      'PATCH',
      `/api/v1/admin/suppressions/${encodeURIComponent(id)}`,
      input,
      suppressionSchema,
    ),
  );
}

export function useDeleteSuppression() {
  return useSettingsMutation((id: string) =>
    sendJson('DELETE', `/api/v1/admin/suppressions/${encodeURIComponent(id)}`),
  );
}

// ─── Single sign-on (docs/adr/0017) ──────────────────────────────

const SSO_KEY = ['admin', 'settings', 'sso'] as const;

export function useAdminSsoSettings() {
  return useQuery({
    queryKey: SSO_KEY,
    queryFn: ({ signal }) =>
      fetchJson('/api/v1/admin/settings/sso', adminSsoSettingsSchema, { signal }),
  });
}

/** Saving or removing also refreshes the sign-in options (button text, redirect). */
function useSsoMutation<TVariables, TResult>(fn: (variables: TVariables) => Promise<TResult>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: async () => {
      await Promise.all([
        client.invalidateQueries({ queryKey: SSO_KEY }),
        client.invalidateQueries({ queryKey: ['auth', 'config'] }),
      ]);
    },
  });
}

export function useSaveSsoSettings() {
  return useSsoMutation((input: UpdateSsoSettingsInput) =>
    sendJson('PUT', '/api/v1/admin/settings/sso', input, adminSsoSettingsSchema),
  );
}

export function useRemoveSsoSettings() {
  return useSsoMutation(() => sendJson('DELETE', '/api/v1/admin/settings/sso'));
}

export function useTestSsoConnection() {
  return useMutation({
    mutationFn: (input: TestSsoConnectionInput) =>
      sendJson('POST', '/api/v1/admin/settings/sso/test', input, ssoTestResultSchema),
  });
}
