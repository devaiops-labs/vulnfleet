import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  authConfigSchema,
  currentUserSchema,
  logoutResultSchema,
  type ChangePasswordInput,
  type LoginInput,
} from '@vulnfleet/shared';
import { fetchJson, sendJson } from '@/lib/api';

export const meQueryKey = ['auth', 'me'] as const;

export function useAuthConfig() {
  return useQuery({
    queryKey: ['auth', 'config'],
    queryFn: ({ signal }) => fetchJson('/api/v1/auth/config', authConfigSchema, { signal }),
    staleTime: Infinity,
  });
}

/** The signed-in user. A 401 means "not signed in" (the query errors, without retries). */
export function useCurrentUser() {
  return useQuery({
    queryKey: meQueryKey,
    queryFn: ({ signal }) => fetchJson('/api/v1/auth/me', currentUserSchema, { signal }),
    staleTime: 60_000,
    retry: false,
  });
}

export function useLogin() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: LoginInput) => sendJson('POST', '/api/v1/auth/login', input),
    onSuccess: async () => {
      client.removeQueries();
      await client.invalidateQueries({ queryKey: meQueryKey });
    },
  });
}

export function useChangePassword() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: ChangePasswordInput) => sendJson('POST', '/api/v1/auth/password', input),
    onSuccess: () => client.invalidateQueries({ queryKey: meQueryKey }),
  });
}

/** Only http(s) URLs are followed after logout (the identity provider logout page). */
export function safeExternalUrl(value: string | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null;
  } catch {
    return null;
  }
}

export function useLogout() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => sendJson('POST', '/api/v1/auth/logout', undefined, logoutResultSchema),
    onSettled: () => {
      client.clear();
    },
  });
}
