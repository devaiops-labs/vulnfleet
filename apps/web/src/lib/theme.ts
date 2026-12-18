import type { ThemePreference } from '@vulnfleet/shared';

export type Theme = 'light' | 'dark';

const STORAGE_KEY = 'vulnfleet.theme';
const EVENT = 'vulnfleet:theme';

/** The theme the user picked with the toggle, if any. It wins over the default theme. */
export function getStoredTheme(): Theme | null {
  const stored = window.localStorage.getItem(STORAGE_KEY);
  return stored === 'light' || stored === 'dark' ? stored : null;
}

/** A theme preference ("system" follows the operating system) as a concrete theme. */
export function resolveTheme(preference: ThemePreference): Theme {
  if (preference !== 'system') return preference;
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function getInitialTheme(preference: ThemePreference = 'system'): Theme {
  return getStoredTheme() ?? resolveTheme(preference);
}

export function currentTheme(): Theme {
  return document.documentElement.classList.contains('dark') ? 'dark' : 'light';
}

/** Applies a theme; `remember` stores it as the user's choice (the toggle does). */
export function applyTheme(theme: Theme, remember = false): void {
  document.documentElement.classList.toggle('dark', theme === 'dark');
  document.documentElement.style.colorScheme = theme;
  if (remember) window.localStorage.setItem(STORAGE_KEY, theme);
  window.dispatchEvent(new Event(EVENT));
}

export function subscribeTheme(listener: () => void): () => void {
  window.addEventListener(EVENT, listener);
  return () => {
    window.removeEventListener(EVENT, listener);
  };
}

/** Forgets the user's choice: the default theme of the installation applies again. */
export function forgetTheme(defaultTheme: ThemePreference): void {
  window.localStorage.removeItem(STORAGE_KEY);
  applyTheme(resolveTheme(defaultTheme));
}
