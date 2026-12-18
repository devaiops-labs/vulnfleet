import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { safeExternalUrl } from '@/features/auth/queries';
import { loginPath } from '@/features/auth/require-auth';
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

const dashboard = {
  '/health/ready': readyBody('up'),
  '/api/v1/overview': overviewBody,
  '/api/v1/trends': emptyTrend,
  '/api/v1/filter-options': filterOptionsBody,
  '/api/v1/images': { items: [], page: 1, pageSize: 5, total: 0 },
};

describe('sign-in', () => {
  it('sends signed-out visitors to the login page, keeping where they were going', async () => {
    mockApi({ ...dashboard, '/api/v1/auth/me': unauthorized });
    renderRoute('/findings?severity=CRITICAL');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(await screen.findByRole('form', { name: 'Local account' })).toBeInTheDocument();
  });

  it('offers single sign-on when it is enabled, with a relative returnTo', async () => {
    mockApi({
      '/api/v1/auth/me': unauthorized,
      '/api/v1/auth/config': {
        mode: 'session',
        localLogin: true,
        oidc: { buttonLabel: 'Sign in with Keycloak', autoRedirect: false },
      },
    });
    renderRoute('/login?returnTo=%2Fimages');
    const link = await screen.findByRole('link', { name: 'Sign in with Keycloak' });
    expect(link).toHaveAttribute('href', '/api/v1/auth/oidc/login?returnTo=%2Fimages');
  });

  it('ignores an absolute returnTo', async () => {
    mockApi({
      '/api/v1/auth/me': unauthorized,
      '/api/v1/auth/config': {
        mode: 'session',
        localLogin: false,
        oidc: { buttonLabel: 'Sign in with SSO', autoRedirect: false },
      },
    });
    renderRoute('/login?returnTo=https%3A%2F%2Fevil.example');
    const link = await screen.findByRole('link', { name: 'Sign in with SSO' });
    expect(link).toHaveAttribute('href', '/api/v1/auth/oidc/login?returnTo=%2F');
    expect(screen.queryByRole('form', { name: 'Local account' })).not.toBeInTheDocument();
  });

  it('posts credentials with the CSRF header and shows a generic error', async () => {
    const calls: RequestInit[] = [];
    mockApi({
      '/api/v1/auth/me': unauthorized,
      '/api/v1/auth/login': () => ({
        status: 401,
        body: {
          type: 'about:blank',
          title: 'Unauthorized',
          status: 401,
          detail: 'Invalid username or password',
        },
      }),
    });
    const fetchSpy = globalThis.fetch as unknown as { mock: { calls: [string, RequestInit?][] } };
    renderRoute('/login');
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Username'), 'alice');
    await user.type(screen.getByLabelText('Password'), 'not-the-password');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password.');
    for (const [url, init] of fetchSpy.mock.calls)
      if (url === '/api/v1/auth/login' && init) calls.push(init);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.method).toBe('POST');
    expect(calls[0]?.headers).toMatchObject({ 'X-Vulnfleet-CSRF': '1' });
    expect(JSON.parse(calls[0]?.body as string)).toEqual({
      username: 'alice',
      password: 'not-the-password',
    });
  });

  it('explains single sign-on failures from the query string', async () => {
    mockApi({ '/api/v1/auth/me': unauthorized });
    renderRoute('/login?error=sso_denied');
    expect(await screen.findByRole('alert')).toHaveTextContent('Your account is disabled');
  });

  it('forces a pending password change before anything else', async () => {
    mockApi({ ...dashboard, '/api/v1/auth/me': { ...adminMe, mustChangePassword: true } });
    renderRoute('/');
    expect(
      await screen.findByRole('heading', { name: 'Change your password' }),
    ).toBeInTheDocument();
    expect(screen.getByText(/temporary password/)).toBeInTheDocument();
  });

  it('checks that the new passwords match before calling the API', async () => {
    mockApi({ '/api/v1/auth/me': { ...adminMe, mustChangePassword: true } });
    renderRoute('/change-password');
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Current password'), 'temporary-password');
    await user.type(screen.getByLabelText('New password'), 'a-brand-new-password');
    await user.type(screen.getByLabelText('Repeat the new password'), 'a-different-password');
    await user.click(screen.getByRole('button', { name: 'Change password' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The new passwords do not match.');
  });
});

describe('signed-in shell', () => {
  it('shows the user, the account menu and the System menu', async () => {
    mockApi(dashboard);
    renderRoute('/');
    const account = await screen.findByTestId('current-user');
    expect(account).toHaveTextContent('Ada Admin');
    expect(account).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(account);
    const menu = screen.getByRole('menu', { name: 'Account' });
    expect(account).toHaveAttribute('aria-expanded', 'true');
    expect(menu).toHaveTextContent('Platform admin');
    expect(menu).toHaveTextContent('Local account');
    expect(within(menu).getByRole('menuitem', { name: 'Change password' })).toBeInTheDocument();
    expect(within(menu).getByRole('menuitem', { name: 'Sign out' })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(account).toHaveFocus();
    const nav = screen.getByRole('navigation', { name: 'Main' });
    expect(await within(nav).findByRole('button', { name: 'System' })).toBeInTheDocument();
  });

  it('hides the System menu from non-admins', async () => {
    mockApi({ ...dashboard, '/api/v1/auth/me': { ...adminMe, isPlatformAdmin: false } });
    renderRoute('/');
    expect(await screen.findByTestId('current-user')).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'Main' });
    expect(within(nav).queryByRole('button', { name: 'System' })).not.toBeInTheDocument();
  });
});

describe('user administration', () => {
  const users = {
    items: [
      {
        id: '00000000-0000-4000-8000-0000000000ad',
        provider: 'local',
        username: 'admin',
        displayName: 'Ada Admin',
        email: null,
        isPlatformAdmin: true,
        disabled: false,
        mustChangePassword: false,
        locked: false,
        issuer: null,
        lastLoginAt: '2026-11-29T10:00:00.000Z',
        createdAt: '2026-11-01T10:00:00.000Z',
        updatedAt: '2026-11-01T10:00:00.000Z',
      },
      {
        id: '00000000-0000-4000-8000-0000000000b0',
        provider: 'oidc',
        username: 'bob',
        displayName: 'Bob Viewer',
        email: 'bob@example.com',
        isPlatformAdmin: false,
        disabled: true,
        mustChangePassword: false,
        locked: false,
        issuer: 'https://sso.example.com/realms/main',
        lastLoginAt: null,
        createdAt: '2026-11-02T10:00:00.000Z',
        updatedAt: '2026-11-02T10:00:00.000Z',
      },
    ],
    page: 1,
    pageSize: 50,
    total: 2,
  };

  it('lists local and single sign-on users with their status as text', async () => {
    mockApi({ '/api/v1/admin/users': users });
    renderRoute('/system/users');
    const bob = (await screen.findByText('Bob Viewer')).closest('tr');
    expect(bob).not.toBeNull();
    const row = within(bob as HTMLElement);
    expect(row.getByText('Single sign-on')).toBeInTheDocument();
    expect(row.getByText('Disabled')).toBeInTheDocument();
    expect(row.getByRole('button', { name: 'Enable' })).toBeInTheDocument();
    expect(row.queryByRole('button', { name: 'Reset password' })).not.toBeInTheDocument();
    // Admins cannot lock themselves out from the screen either.
    const self = within(
      screen.getByText('Ada Admin', { selector: 'div' }).closest('tr') as HTMLElement,
    );
    expect(self.getByRole('button', { name: 'Disable' })).toBeDisabled();
  });
});

describe('helpers', () => {
  it('builds login paths and only follows http(s) logout URLs', () => {
    expect(loginPath('/', '')).toBe('/login');
    expect(loginPath('/findings', '?q=x')).toBe('/login?returnTo=%2Ffindings%3Fq%3Dx');
    expect(safeExternalUrl('https://sso.example.com/logout?x=1')).toBe(
      'https://sso.example.com/logout?x=1',
    );
    expect(safeExternalUrl('javascript:alert(1)')).toBeNull();
    expect(safeExternalUrl(null)).toBeNull();
  });
});

describe('account menu', () => {
  it('shows the email, the access and the sign-in method of a single sign-on user', async () => {
    mockApi({
      ...dashboard,
      '/api/v1/auth/me': {
        ...adminMe,
        username: 'alice',
        displayName: 'Alice Example',
        email: 'alice@example.test',
        provider: 'oidc',
        isPlatformAdmin: false,
      },
    });
    renderRoute('/');
    const user = userEvent.setup();
    await user.click(await screen.findByTestId('current-user'));
    const menu = screen.getByRole('menu', { name: 'Account' });
    expect(menu).toHaveTextContent('alice@example.test');
    expect(menu).toHaveTextContent('Single sign-on');
    expect(menu).toHaveTextContent('User');
    expect(menu).not.toHaveTextContent('Platform admin');
    // Single sign-on users change their password at the provider.
    expect(within(menu).queryByRole('menuitem', { name: 'Change password' })).toBeNull();
  });

  it('switches the theme and goes back to the default with Auto', async () => {
    mockApi(dashboard);
    renderRoute('/');
    const user = userEvent.setup();
    await user.click(await screen.findByTestId('current-user'));
    await user.click(screen.getByRole('menuitemradio', { name: 'Dark' }));
    expect(document.documentElement).toHaveClass('dark');
    expect(window.localStorage.getItem('vulnfleet.theme')).toBe('dark');
    expect(screen.getByRole('menuitemradio', { name: 'Dark' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
    await user.click(screen.getByRole('menuitemradio', { name: 'Auto' }));
    expect(window.localStorage.getItem('vulnfleet.theme')).toBeNull();
    expect(screen.getByRole('menuitemradio', { name: 'Auto' })).toHaveAttribute(
      'aria-checked',
      'true',
    );
  });

  it('closes when clicking outside', async () => {
    mockApi(dashboard);
    renderRoute('/');
    const user = userEvent.setup();
    await user.click(await screen.findByTestId('current-user'));
    expect(screen.getByRole('menu')).toBeInTheDocument();
    await user.click(screen.getByRole('main'));
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
  });

  it('shows the release in the side menu', async () => {
    mockApi(dashboard);
    renderRoute('/');
    await screen.findByTestId('current-user');
    expect(screen.getByTestId('app-version')).toHaveTextContent(/^v\d+\.\d+\.\d+/);
  });
});
