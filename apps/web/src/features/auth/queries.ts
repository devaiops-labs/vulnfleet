import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  authConfigSchema,
  currentUserSchema,
  logoutResultSchema,
  type ChangePasswordInput,
  type LoginInput,
} from '@vulnfleet/shared';
import { ApiError, fetchJson, sendJson } from '@/lib/api';
import { meQueryKey, sessionExpiredQueryKey } from './session';

export { meQueryKey, sessionExpiredQueryKey };

export function useAuthConfig() {
  return useQuery({
    queryKey: ['auth', 'config'],
    queryFn: ({ signal }) => fetchJson('/api/v1/auth/config', authConfigSchema, { signal }),
    staleTime: Infinity,
  });
}

/**
 * The signed-in user, or null when nobody is signed in (the API answered 401). "Signed
 * out" is data, not an error: a failed refetch never leaves an old user in the cache that
 * one screen trusts while another one does not.
 */
export function useCurrentUser() {
  const client = useQueryClient();
  return useQuery({
    queryKey: meQueryKey,
    queryFn: async ({ signal }) => {
      try {
        return await fetchJson('/api/v1/auth/me', currentUserSchema, { signal });
      } catch (error) {
        if (!(error instanceof ApiError) || error.status !== 401) throw error;
        // Someone was signed in a moment ago: their session ended on the server.
        if (client.getQueryData(meQueryKey)) client.setQueryData(sessionExpiredQueryKey, true);
        return null;
      }
    },
    staleTime: 60_000,
    retry: false,
    // After a failed check, a component that mounts must not start it over: the layout would
    // go back to "Checking your session…", unmount that component, and never settle.
    retryOnMount: false,
  });
}

/** True once, after a signed-in user's session ended on the server. */
export function useSessionExpired(): boolean {
  const client = useQueryClient();
  return client.getQueryData<boolean>(sessionExpiredQueryKey) === true;
}

export function useLogin() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: LoginInput) => sendJson('POST', '/api/v1/auth/login', input),
    onSuccess: async () => {
      // Nothing from the previous session (or user) survives a new sign-in.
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
