import { useSyncExternalStore } from 'react';
import { currentTheme, subscribeTheme } from '@/lib/theme';

/** The theme on screen. The user picks one in the account menu (features/auth/user-menu.tsx). */
export function useTheme() {
  return useSyncExternalStore(subscribeTheme, currentTheme);
}
