import { MutationCache, QueryCache, QueryClient } from '@tanstack/react-query';
import { ApiError } from '@/lib/api';
import { meQueryKey, sessionExpiredQueryKey } from '@/features/auth/session';

/**
 * A 401 from any request while a user is signed in means the session ended on the server
 * (idle timeout, absolute lifetime, disabled account, single sign-on turned off). The
 * signed-in user is replaced with "nobody" at once, so every screen agrees on it: the app
 * shell goes to the sign-in page and the sign-in page does not send the browser back.
 * Keeping the old user next to the error is what made 0.3.0 bounce between the two pages.
 */
export function endExpiredSession(client: QueryClient, error: unknown): void {
  if (!(error instanceof ApiError) || error.status !== 401) return;
  const me = client.getQueryData(meQueryKey);
  if (!me) return;
  client.setQueryData(sessionExpiredQueryKey, true);
  client.setQueryData(meQueryKey, null);
}

interface QueryClientOptions {
  /** Tests turn retries off. */
  retry?: false;
}

export function createQueryClient(options: QueryClientOptions = {}): QueryClient {
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({
      onError: (error) => {
        endExpiredSession(client, error);
      },
    }),
    mutationCache: new MutationCache({
      // A failed sign-in is a 401 as well, but nobody is signed in then: nothing ends.
      onError: (error) => {
        endExpiredSession(client, error);
      },
    }),
    defaultOptions: {
      queries: {
        staleTime: 15_000,
        retry:
          options.retry ??
          ((failureCount, error) =>
            !(error instanceof ApiError && error.status < 500) && failureCount < 2),
      },
    },
  });
  return client;
}
