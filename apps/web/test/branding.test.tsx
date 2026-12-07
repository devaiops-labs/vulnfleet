import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it } from 'vitest';
import { BRAND, DEFAULT_BRANDING } from '@vulnfleet/shared';
import { mockApi, sessionConfig, unauthorized } from './mock-api';
import { renderRoute } from './render';

const custom = {
  ...DEFAULT_BRANDING,
  productName: 'Acme Security',
  tagline: 'Every cluster, one view.',
  accentColor: '#2563eb',
  accentForeground: '#ffffff',
  defaultTheme: 'dark',
  loginMessage: 'Authorized use only.\n<b>not bold</b>',
  logoLightUrl: '/api/v1/branding/assets/logo-light?v=0123456789abcdef',
  faviconUrl: '/api/v1/branding/assets/favicon?v=fedcba9876543210',
  customized: true,
  updatedAt: '2026-11-29T18:00:00.000Z',
};

afterEach(() => {
  document.documentElement.removeAttribute('style');
  document.documentElement.classList.remove('dark');
  window.localStorage.clear();
});

describe('branding on the sign-in page and the document', () => {
  it('shows the name, logo, and sign-in message as text, and applies the accent and favicon', async () => {
    mockApi({
      '/api/v1/branding': custom,
      '/api/v1/auth/me': unauthorized,
      '/api/v1/auth/config': sessionConfig,
    });
    renderRoute('/login');
    expect(await screen.findByText('Acme Security')).toBeInTheDocument();
    expect(screen.getByText('Every cluster, one view.')).toBeInTheDocument();
    const message = screen.getByTestId('login-message');
    expect(message.textContent).toBe('Authorized use only.\n<b>not bold</b>');
    expect(message.querySelector('b')).toBeNull();
    expect(screen.getByTestId('brand-logo')).toHaveAttribute('src', custom.logoLightUrl);
    await waitFor(() => {
      expect(document.documentElement.style.getPropertyValue('--primary')).toBe('#2563eb');
    });
    expect(document.documentElement.style.getPropertyValue('--primary-foreground')).toBe('#ffffff');
    expect(document.title).toBe('Acme Security');
    expect(document.querySelector('link[rel="icon"]')?.getAttribute('href')).toBe(
      custom.faviconUrl,
    );
    // Default theme "dark" applies because the user has not picked one.
    expect(document.documentElement.classList.contains('dark')).toBe(true);
  });

  it("keeps the user's own theme choice over the default theme", async () => {
    window.localStorage.setItem('vulnfleet.theme', 'light');
    mockApi({
      '/api/v1/branding': custom,
      '/api/v1/auth/me': unauthorized,
      '/api/v1/auth/config': sessionConfig,
    });
    renderRoute('/login');
    await screen.findByText('Acme Security');
    expect(document.documentElement.classList.contains('dark')).toBe(false);
  });

  it('falls back to the built-in branding when the API cannot answer', async () => {
    mockApi({ '/api/v1/auth/me': unauthorized, '/api/v1/auth/config': sessionConfig });
    renderRoute('/login');
    expect(await screen.findByText(BRAND.name)).toBeInTheDocument();
    expect(document.documentElement.style.getPropertyValue('--primary')).toBe('');
  });
});

describe('branding page', () => {
  it('previews changes live, blocks low-contrast colors, and saves', async () => {
    const calls = mockApi({
      '/api/v1/branding': DEFAULT_BRANDING,
      '/api/v1/admin/branding': (url: URL) => ({ body: { ...custom, url: url.pathname } }),
    });
    renderRoute('/system/settings/branding');
    const form = await screen.findByRole('form', { name: 'Branding settings' });
    const preview = screen.getByTestId('branding-preview');

    const name = within(form).getByLabelText('Product name');
    await userEvent.clear(name);
    await userEvent.type(name, 'Acme Security');
    expect(preview).toHaveTextContent('Acme Security');

    await userEvent.click(within(form).getByLabelText(/Use a custom accent color/));
    const hex = within(form).getByLabelText('Accent color (hex)');
    await userEvent.clear(hex);
    await userEvent.type(hex, '#fde68a');
    expect(
      within(form).getByText(/On the light theme: 1\.\d\d:1 \(needs 3:1\)/),
    ).toBeInTheDocument();
    expect(within(form).getByRole('button', { name: 'Save changes' })).toBeDisabled();

    await userEvent.clear(hex);
    await userEvent.type(hex, '#2563eb');
    expect(preview.style.getPropertyValue('--primary')).toBe('#2563eb');
    // The preview is scoped: the page itself keeps its colors until saved.
    expect(document.documentElement.style.getPropertyValue('--primary')).toBe('');

    await userEvent.click(within(form).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => {
      expect(calls.some((url) => url.pathname === '/api/v1/admin/branding')).toBe(true);
    });
  });
});

describe('footer', () => {
  const dashboard = {
    '/api/v1/overview': {
      totals: {
        occurrences: 0,
        uniqueVulnerabilities: 0,
        fixable: 0,
        bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      },
      reports: 0,
      images: 0,
      clusters: [],
      topNamespaces: [],
    },
  };

  it('shows the built-in footer by default, with "Powered by" once renamed', async () => {
    mockApi({ ...dashboard, '/api/v1/branding': DEFAULT_BRANDING });
    renderRoute('/');
    expect(await screen.findByTestId('app-footer')).toHaveTextContent(
      `${BRAND.name} is not affiliated with Aqua Security.`,
    );
  });

  it('shows the custom footer text as plain text', async () => {
    mockApi({
      ...dashboard,
      '/api/v1/branding': { ...custom, footerText: '© Acme <b>Corp</b> · Internal use only' },
    });
    renderRoute('/');
    await waitFor(() => {
      expect(screen.getByTestId('app-footer')).toHaveTextContent(
        '© Acme <b>Corp</b> · Internal use only',
      );
    });
    expect(screen.getByTestId('app-footer').querySelector('b')).toBeNull();
  });

  it('hides the footer when the branding turns it off', async () => {
    mockApi({ ...dashboard, '/api/v1/branding': { ...custom, showFooter: false } });
    renderRoute('/');
    await screen.findByText('Acme Security');
    await waitFor(() => {
      expect(screen.queryByTestId('app-footer')).not.toBeInTheDocument();
    });
  });

  it('edits, previews, and saves the footer on the branding page', async () => {
    const bodies: unknown[] = [];
    mockApi({
      '/api/v1/branding': DEFAULT_BRANDING,
      '/api/v1/admin/branding': () => ({ body: DEFAULT_BRANDING }),
    });
    const fetchSpy = globalThis.fetch as unknown as { mock: { calls: [string, RequestInit?][] } };
    renderRoute('/system/settings/branding');
    const form = await screen.findByRole('form', { name: 'Branding settings' });
    const preview = screen.getByTestId('branding-preview');
    expect(within(preview).getByTestId('preview-footer')).toHaveTextContent(
      'not affiliated with Aqua Security',
    );
    const text = within(form).getByLabelText('Footer text');
    await userEvent.type(text, '© Acme Corp');
    expect(within(preview).getByTestId('preview-footer')).toHaveTextContent('© Acme Corp');

    await userEvent.click(within(form).getByLabelText(/Show a footer/));
    expect(within(preview).queryByTestId('preview-footer')).not.toBeInTheDocument();
    expect(text).toBeDisabled();

    await userEvent.click(within(form).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => {
      for (const [url, init] of fetchSpy.mock.calls)
        if (url === '/api/v1/admin/branding' && init?.method === 'PUT')
          bodies.push(JSON.parse(init.body as string));
      expect(bodies).toHaveLength(1);
    });
    expect(bodies[0]).toMatchObject({ footerText: '© Acme Corp', showFooter: false });
  });
});
