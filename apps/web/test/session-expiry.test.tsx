import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { meQueryKey } from '@/features/auth/queries';
import { browser } from '@/routes/login-page';
import {
  adminMe,
  emptyTrend,
  filterOptionsBody,
  mockApi,
  overviewBody,
  readyBody,
  unauthorized,
} from './mock-api';
import { renderRoute } from './render';

/**
 * A signed-in user whose session ends on the server: every request answers 401 from the
 * moment `expire()` is called, as the api does after the idle timeout.
 */
function expiringSession(oidc: { buttonLabel: string; autoRedirect: boolean } | null = null) {
  let expired = false;
  const signedIn = (body: unknown) => (): { status?: number; body: unknown } =>
    expired ? unauthorized() : { body };
  const calls = mockApi({
    '/api/v1/auth/me': signedIn(adminMe),
    '/api/v1/auth/config': { mode: 'session', localLogin: true, oidc },
    '/health/ready': readyBody('up'),
    '/api/v1/overview': signedIn(overviewBody),
    '/api/v1/trends': signedIn(emptyTrend),
    '/api/v1/filter-options': signedIn(filterOptionsBody),
    '/api/v1/images': signedIn({ items: [], page: 1, pageSize: 5, total: 0 }),
    '/api/v1/findings': signedIn({ items: [], page: 1, pageSize: 50, total: 0 }),
  });
  return {
    calls,
    expire: () => {
      expired = true;
    },
  };
}

const meCalls = (calls: URL[]) => calls.filter((url) => url.pathname === '/api/v1/auth/me');

afterEach(() => {
  vi.restoreAllMocks();
});

describe('session expiry', () => {
  it('goes to the sign-in page once when the user check fails, without bouncing back', async () => {
    const session = expiringSession();
    const { client, router } = renderRoute('/');
    expect(await screen.findByTestId('current-user')).toHaveTextContent('Ada Admin');

    // 0.3.0: the failed refetch kept the old user next to the error. The app shell sent
    // the browser to /login, the sign-in page saw a user and sent it back: forever.
    const paths: string[] = [];
    const unsubscribe = router.subscribe((state) => paths.push(state.location.pathname));
    session.expire();
    await act(() => client.invalidateQueries({ queryKey: meQueryKey }));

    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByTestId('session-expired')).toHaveTextContent('Your session has expired');
    // Give a loop the time to show itself.
    await new Promise((resolve) => setTimeout(resolve, 200));
    unsubscribe();
    expect(router.state.location.pathname).toBe('/login');
    expect(paths.filter((path) => path === '/login').length).toBeLessThanOrEqual(1);
    expect(paths).not.toContain('/');
    expect(client.getQueryData(meQueryKey)).toBeNull();
    expect(meCalls(session.calls).length).toBeLessThanOrEqual(3);
  });

  it('ends the session when any request answers 401, keeping the page to come back to', async () => {
    const session = expiringSession();
    const { client, router } = renderRoute('/');
    expect(await screen.findByTestId('current-user')).toBeInTheDocument();
    // The dashboard has finished loading: the 401 comes from the next page.
    expect((await screen.findAllByText('payments')).length).toBeGreaterThan(0);
    // Branding is not mocked here and retries once after a second (its own retry option),
    // which outlasts waitFor: it has nothing to do with the dashboard, so it is not waited for.
    await waitFor(() => {
      expect(
        client.isFetching({
          predicate: (q) => !['health', 'branding'].includes(String(q.queryKey[0])),
        }),
      ).toBe(0);
    });
    session.expire();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Vulnerabilities' }));
    await user.click(screen.getByRole('link', { name: 'Findings' }));

    expect(await screen.findByTestId('session-expired')).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/login');
    expect(router.state.location.search).toBe('?returnTo=%2Ffindings');
    expect(screen.queryByTestId('current-user')).not.toBeInTheDocument();
  });

  it('with automatic single sign-on, goes to the identity provider exactly once', async () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => undefined);
    const session = expiringSession({ buttonLabel: 'Sign in with Keycloak', autoRedirect: true });
    const { client } = renderRoute('/images');
    expect(await screen.findByTestId('current-user')).toBeInTheDocument();
    session.expire();
    await act(() => client.invalidateQueries());

    await waitFor(() => {
      expect(assign).toHaveBeenCalledWith('/api/v1/auth/oidc/login?returnTo=%2Fimages');
    });
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(assign).toHaveBeenCalledTimes(1);
  });

  it('does not call a fresh visit an expired session', async () => {
    mockApi({ '/api/v1/auth/me': unauthorized });
    renderRoute('/');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByTestId('session-expired')).not.toBeInTheDocument();
  });

  it('keeps a signed-out user signed out when a sign-in attempt fails', async () => {
    mockApi({
      '/api/v1/auth/me': unauthorized,
      '/api/v1/auth/login': unauthorized,
    });
    renderRoute('/login');
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Username'), 'alice');
    await user.type(screen.getByLabelText('Password'), 'not-the-password');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password.');
    expect(screen.queryByTestId('session-expired')).not.toBeInTheDocument();
  });
});
