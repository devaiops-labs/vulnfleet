import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { browser, shouldRedirectToSso } from '@/routes/login-page';
import { REDIRECT_HELP_DELAY_MS } from '@/features/auth/auth-screen';
import { mockApi, unauthorized } from './mock-api';
import { renderRoute } from './render';

const autoRedirectConfig = {
  mode: 'session',
  localLogin: true,
  oidc: { buttonLabel: 'Use company login', autoRedirect: true },
};

describe('sign-in page with single sign-on', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows the configured button text and the local form', async () => {
    mockApi({
      '/api/v1/auth/me': unauthorized,
      '/api/v1/auth/config': {
        mode: 'session',
        localLogin: true,
        oidc: { buttonLabel: 'Entrar com a conta Acme', autoRedirect: false },
      },
    });
    renderRoute('/login');
    expect(await screen.findByRole('link', { name: 'Entrar com a conta Acme' })).toHaveAttribute(
      'href',
      '/api/v1/auth/oidc/login?returnTo=%2F',
    );
    expect(screen.getByRole('form', { name: 'Local account' })).toBeInTheDocument();
  });

  it('redirects straight to the provider and hides the local form', async () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => undefined);
    mockApi({ '/api/v1/auth/me': unauthorized, '/api/v1/auth/config': autoRedirectConfig });
    renderRoute('/login?returnTo=%2Ffindings');
    await waitFor(() => {
      expect(assign).toHaveBeenCalledWith('/api/v1/auth/oidc/login?returnTo=%2Ffindings');
    });
    // A full-page wait instead of the sign-in card (0.10.0).
    expect(screen.getByRole('heading', { name: 'Redirecting to sign-in' })).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('your organization’s sign-in page');
    expect(screen.queryByRole('link', { name: 'Use company login' })).not.toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'Local account' })).not.toBeInTheDocument();
  });

  it('never shows the sign-in card or the application on the way to the provider', async () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => undefined);
    mockApi({ '/api/v1/auth/me': unauthorized, '/api/v1/auth/config': autoRedirectConfig });
    const seen = new Set<string>();
    const observer = new MutationObserver(() => {
      if (screen.queryByRole('navigation', { name: 'Main' })) seen.add('menu');
      if (screen.queryByRole('heading', { name: 'Sign in' })) seen.add('card');
      if (screen.queryByRole('link', { name: 'Use company login' })) seen.add('card');
    });
    observer.observe(document.body, { childList: true, subtree: true });
    renderRoute('/findings?severity=CRITICAL');
    await waitFor(() => {
      expect(assign).toHaveBeenCalledWith(
        '/api/v1/auth/oidc/login?returnTo=%2Ffindings%3Fseverity%3DCRITICAL',
      );
    });
    observer.disconnect();
    expect([...seen]).toEqual([]);
  });

  it('offers other ways in when the redirect takes long', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      vi.spyOn(browser, 'assign').mockImplementation(() => undefined);
      mockApi({ '/api/v1/auth/me': unauthorized, '/api/v1/auth/config': autoRedirectConfig });
      renderRoute('/login?returnTo=%2Ffindings');
      await screen.findByRole('heading', { name: 'Redirecting to sign-in' });
      expect(screen.queryByRole('link')).not.toBeInTheDocument();
      act(() => {
        vi.advanceTimersByTime(REDIRECT_HELP_DELAY_MS);
      });
      expect(screen.getByRole('link', { name: 'Continue to sign-in' })).toHaveAttribute(
        'href',
        '/api/v1/auth/oidc/login?returnTo=%2Ffindings',
      );
      expect(screen.getByRole('link', { name: 'Sign in with a local account' })).toHaveAttribute(
        'href',
        '/login?local=1&returnTo=%2Ffindings',
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps a way in for local accounts: /login?local=1', async () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => undefined);
    mockApi({ '/api/v1/auth/me': unauthorized, '/api/v1/auth/config': autoRedirectConfig });
    renderRoute('/login?local=1');
    expect(await screen.findByRole('form', { name: 'Local account' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Use company login' })).toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();
  });

  it('does not redirect again after a failed sign-in or a sign-out', async () => {
    const assign = vi.spyOn(browser, 'assign').mockImplementation(() => undefined);
    mockApi({ '/api/v1/auth/me': unauthorized, '/api/v1/auth/config': autoRedirectConfig });
    renderRoute('/login?error=sso_failed');
    expect(await screen.findByText(/Single sign-on did not complete/)).toBeInTheDocument();
    const local = await screen.findByRole('link', { name: 'Sign in with a local account' });
    expect(local).toHaveAttribute('href', '/login?local=1&returnTo=%2F');
    expect(screen.queryByRole('form', { name: 'Local account' })).not.toBeInTheDocument();
    expect(assign).not.toHaveBeenCalled();

    const params = (query: string) => new URLSearchParams(query);
    const oidc = { autoRedirect: true };
    expect(shouldRedirectToSso(params(''), oidc)).toBe(true);
    expect(shouldRedirectToSso(params('signedOut=1'), oidc)).toBe(false);
    expect(shouldRedirectToSso(params('local=1'), oidc)).toBe(false);
    expect(shouldRedirectToSso(params(''), { autoRedirect: false })).toBe(false);
    expect(shouldRedirectToSso(params(''), null)).toBe(false);
  });
});

const supportedTypes = [
  {
    type: 'keycloak-oidc',
    label: 'Keycloak (OpenID Connect)',
    description: 'Authorization code flow with PKCE.',
  },
];
const urls = {
  redirectUri: 'https://vulnfleet.example.com/api/v1/auth/oidc/callback',
  postLogoutRedirectUri: 'https://vulnfleet.example.com/login',
  backchannelLogoutUri: 'https://vulnfleet.example.com/api/v1/auth/oidc/backchannel-logout',
  localSignInUrl: 'https://vulnfleet.example.com/login?local=1',
};
const configured = {
  supportedTypes,
  urls,
  localLoginEnabled: true,
  provider: {
    type: 'keycloak-oidc',
    enabled: true,
    issuerUrl: 'https://kc.example.com/realms/acme',
    clientId: 'vulnfleet',
    clientSecretSet: true,
    scopes: 'openid profile email',
    buttonLabel: 'Sign in with Keycloak',
    autoRedirect: false,
    importedFromEnv: false,
    updatedAt: '2026-12-03T10:00:00.000Z',
  },
};

type FetchSpy = { mock: { calls: [RequestInfo, RequestInit?][] } };
const requests = (method: string) =>
  (globalThis.fetch as unknown as FetchSpy).mock.calls
    .filter(([, init]) => init?.method === method)
    .map(([input, init]) => ({
      url: typeof input === 'string' ? input : input.url,
      body: JSON.parse((init?.body as string | undefined) ?? 'null') as unknown,
    }));

describe('System > Settings > Single sign on', () => {
  it('lists the supported types and the addresses to register', async () => {
    mockApi({
      '/api/v1/admin/settings/sso': {
        supportedTypes,
        urls,
        localLoginEnabled: true,
        provider: null,
      },
    });
    renderRoute('/system/settings/sso');
    expect(await screen.findByRole('heading', { name: 'Single sign on' })).toBeInTheDocument();
    expect(await screen.findByText('Not configured')).toBeInTheDocument();
    const types = screen.getByRole('radiogroup', { name: 'Provider type' });
    expect(within(types).getByRole('radio', { name: /Keycloak \(OpenID Connect\)/ })).toBeChecked();
    expect(within(types).getAllByRole('radio')).toHaveLength(1);
    expect(screen.getByText(urls.redirectUri)).toBeInTheDocument();
    expect(screen.getByText(urls.backchannelLogoutUri)).toBeInTheDocument();
    // Nothing to redirect to until it is enabled.
    expect(
      screen.getByRole('checkbox', { name: /redirect to Keycloak automatically/ }),
    ).toBeDisabled();
    expect(screen.getByRole('link', { name: 'Single sign on' })).toHaveAttribute(
      'href',
      '/system/settings/sso',
    );
  });

  it('never shows the stored secret, and sends it only when typed', async () => {
    mockApi({ '/api/v1/admin/settings/sso': () => ({ body: configured }) });
    renderRoute('/system/settings/sso');
    const form = await screen.findByRole('form', { name: 'Single sign on' });
    const secret = within(form).getByLabelText('Client secret');
    expect(secret).toHaveValue('');
    expect(secret).toHaveAttribute('type', 'password');
    expect(secret).not.toBeRequired();

    const label = within(form).getByLabelText('Button text');
    await userEvent.clear(label);
    await userEvent.type(label, 'Entrar com Keycloak');
    await userEvent.click(
      within(form).getByRole('checkbox', { name: /redirect to Keycloak automatically/ }),
    );
    await userEvent.click(within(form).getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      expect(requests('PUT')).toHaveLength(1);
    });
    expect(requests('PUT')[0]).toEqual({
      url: '/api/v1/admin/settings/sso',
      body: {
        type: 'keycloak-oidc',
        enabled: true,
        issuerUrl: 'https://kc.example.com/realms/acme',
        clientId: 'vulnfleet',
        scopes: 'openid profile email',
        buttonLabel: 'Entrar com Keycloak',
        autoRedirect: true,
      },
    });
  });

  it('tests the connection and shows each step', async () => {
    mockApi({
      '/api/v1/admin/settings/sso/test': {
        ok: false,
        steps: [
          { name: 'discovery', status: 'ok', message: 'Found https://kc.example.com/realms/acme.' },
          {
            name: 'client',
            status: 'error',
            message: 'The provider rejected the client ID or secret (invalid_client).',
          },
        ],
        provider: null,
      },
      '/api/v1/admin/settings/sso': () => ({ body: configured }),
    });
    renderRoute('/system/settings/sso');
    const form = await screen.findByRole('form', { name: 'Single sign on' });
    await userEvent.type(within(form).getByLabelText('Client secret'), 'typed-secret');
    await userEvent.click(within(form).getByRole('button', { name: 'Test connection' }));
    const result = await screen.findByRole('status', { name: 'Connection test result' });
    expect(result).toHaveTextContent('Connection test failed.');
    expect(result).toHaveTextContent('rejected the client ID or secret');
    expect(requests('POST')[0]?.body).toEqual({
      type: 'keycloak-oidc',
      issuerUrl: 'https://kc.example.com/realms/acme',
      clientId: 'vulnfleet',
      clientSecret: 'typed-secret',
    });
  });
});
