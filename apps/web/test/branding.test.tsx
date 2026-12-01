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
