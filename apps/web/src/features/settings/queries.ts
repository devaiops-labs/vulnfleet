import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  adminEmailSettingsSchema,
  apiTokenListSchema,
  createdApiTokenSchema,
  type CreateApiTokenInput,
  adminSsoSettingsSchema,
  emailStatusSchema,
  emailTestResultSchema,
  findingsReportResultSchema,
  namespaceExclusionListSchema,
  namespaceExclusionSchema,
  type CreateNamespaceExclusionInput,
  type NamespaceExclusionListQuery,
  type UpdateNamespaceExclusionInput,
  type SendFindingsReportBody,
  type TestEmailSettingsBody,
  type UpdateEmailSettingsBody,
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

// ─── Namespace exclusions (docs/adr/0018) ────────────────────────

export function useNamespaceExclusions(query: NamespaceExclusionListQuery) {
  return useQuery({
    queryKey: ['admin', 'namespace-exclusions', query],
    queryFn: ({ signal }) =>
      fetchJson(
        `/api/v1/admin/namespace-exclusions${toQueryString({ q: query.q || undefined })}`,
        namespaceExclusionListSchema,
        { signal },
      ),
    placeholderData: keepPreviousData,
  });
}

/** The form sends what the user typed; the API trims and lower-cases it. */
export function useCreateNamespaceExclusion() {
  return useSettingsMutation((input: CreateNamespaceExclusionInput) =>
    sendJson('POST', '/api/v1/admin/namespace-exclusions', input, namespaceExclusionSchema),
  );
}

export function useUpdateNamespaceExclusion() {
  return useSettingsMutation(({ id, ...input }: UpdateNamespaceExclusionInput & { id: string }) =>
    sendJson(
      'PATCH',
      `/api/v1/admin/namespace-exclusions/${encodeURIComponent(id)}`,
      input,
      namespaceExclusionSchema,
    ),
  );
}

export function useDeleteNamespaceExclusion() {
  return useSettingsMutation((id: string) =>
    sendJson('DELETE', `/api/v1/admin/namespace-exclusions/${encodeURIComponent(id)}`),
  );
}

// ─── Email (docs/adr/0019) ───────────────────────────────────────

const EMAIL_KEY = ['admin', 'settings', 'email'] as const;
const EMAIL_STATUS_KEY = ['settings', 'email'] as const;

/** Whether reports can be emailed, for every signed-in user. */
export function useEmailStatus() {
  return useQuery({
    queryKey: EMAIL_STATUS_KEY,
    queryFn: ({ signal }) => fetchJson('/api/v1/settings/email', emailStatusSchema, { signal }),
    staleTime: 60_000,
  });
}

export function useAdminEmailSettings() {
  return useQuery({
    queryKey: EMAIL_KEY,
    queryFn: ({ signal }) =>
      fetchJson('/api/v1/admin/settings/email', adminEmailSettingsSchema, { signal }),
  });
}

function useEmailMutation<TVariables, TResult>(fn: (variables: TVariables) => Promise<TResult>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: async () => {
      await Promise.all([
        client.invalidateQueries({ queryKey: EMAIL_KEY }),
        client.invalidateQueries({ queryKey: EMAIL_STATUS_KEY }),
      ]);
    },
  });
}

export function useSaveEmailSettings() {
  return useEmailMutation((input: UpdateEmailSettingsBody) =>
    sendJson('PUT', '/api/v1/admin/settings/email', input, adminEmailSettingsSchema),
  );
}

export function useRemoveEmailSettings() {
  return useEmailMutation(() => sendJson('DELETE', '/api/v1/admin/settings/email'));
}

export function useTestEmailSettings() {
  return useMutation({
    mutationFn: (input: TestEmailSettingsBody) =>
      sendJson('POST', '/api/v1/admin/settings/email/test', input, emailTestResultSchema),
  });
}

export function useSendFindingsReport() {
  return useMutation({
    mutationFn: (input: SendFindingsReportBody) =>
      sendJson('POST', '/api/v1/findings/email', input, findingsReportResultSchema),
  });
}

// ─── API tokens (docs/adr/0026) ──────────────────────────────────

const API_TOKENS_KEY = ['admin', 'api-tokens'] as const;

export function useApiTokens() {
  return useQuery({
    queryKey: API_TOKENS_KEY,
    queryFn: ({ signal }) => fetchJson('/api/v1/admin/api-tokens', apiTokenListSchema, { signal }),
  });
}

export function useCreateApiToken() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: CreateApiTokenInput) =>
      sendJson('POST', '/api/v1/admin/api-tokens', input, createdApiTokenSchema),
    onSuccess: () => client.invalidateQueries({ queryKey: API_TOKENS_KEY }),
    // The answer carries the token: drop it as soon as the page stops showing it.
    gcTime: 0,
  });
}

export function useDeleteApiToken() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      sendJson('DELETE', `/api/v1/admin/api-tokens/${encodeURIComponent(id)}`),
    onSuccess: () => client.invalidateQueries({ queryKey: API_TOKENS_KEY }),
  });
}
