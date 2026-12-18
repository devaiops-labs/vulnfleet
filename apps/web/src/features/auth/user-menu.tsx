import {
  ChevronDown,
  KeyRound,
  LogOut,
  Monitor,
  Moon,
  ShieldCheck,
  Sun,
  UserRound,
  type LucideIcon,
} from 'lucide-react';
import { useEffect, useId, useRef, useState, useSyncExternalStore } from 'react';
import { useNavigate } from 'react-router';
import type { CurrentUserDto } from '@vulnfleet/shared';
import { useTheme } from '@/components/theme-toggle';
import { useBranding } from '@/features/branding/branding';
import { applyTheme, forgetTheme, getStoredTheme, subscribeTheme, type Theme } from '@/lib/theme';
import { cn } from '@/lib/utils';
import { safeExternalUrl, useCurrentUser, useLogout } from './queries';

const PROVIDER_LABEL: Record<CurrentUserDto['provider'], string> = {
  local: 'Local account',
  oidc: 'Single sign-on',
  dev: 'Development',
};

/** Up to two letters for the avatar: first and last word of the name. */
export function initialsOf(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  const first = words[0]?.[0] ?? '?';
  const last = words.length > 1 ? (words.at(-1)?.[0] ?? '') : '';
  return `${first}${last}`.toUpperCase();
}

function Avatar({ name, large = false }: { name: string; large?: boolean }) {
  return (
    <span
      aria-hidden
      className={cn(
        'flex shrink-0 items-center justify-center rounded-full bg-primary font-semibold text-primary-foreground',
        large ? 'size-10 text-sm' : 'size-7 text-xs',
      )}
    >
      {initialsOf(name)}
    </span>
  );
}

type ThemeChoice = Theme | 'auto';

const THEME_CHOICES: { value: ThemeChoice; label: string; icon: LucideIcon; title: string }[] = [
  { value: 'light', label: 'Light', icon: Sun, title: 'Light theme' },
  { value: 'dark', label: 'Dark', icon: Moon, title: 'Dark theme' },
  {
    value: 'auto',
    label: 'Auto',
    icon: Monitor,
    title: 'The default theme of this installation',
  },
];

const itemClass =
  'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm outline-none hover:bg-accent focus-visible:bg-accent disabled:opacity-50';

/**
 * Account menu in the header: one button with the user's avatar and name that opens the
 * profile (name, email, access, sign-in method), the theme choice, and the account actions.
 */
export function UserMenu() {
  const me = useCurrentUser();
  const logout = useLogout();
  const navigate = useNavigate();
  const branding = useBranding();
  const theme = useTheme();
  const stored = useSyncExternalStore(subscribeTheme, getStoredTheme);
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;
    // Focus the first item, like a native menu.
    menuRef.current?.querySelector<HTMLElement>('[role^="menuitem"]')?.focus();
    const onPointerDown = (event: PointerEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
    };
  }, [open]);

  if (!me.data) return null;
  const user = me.data;

  const close = (focusButton = true) => {
    setOpen(false);
    if (focusButton) buttonRef.current?.focus();
  };

  const onMenuKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const items = [
      ...(menuRef.current?.querySelectorAll<HTMLElement>('[role^="menuitem"]:not(:disabled)') ??
        []),
    ];
    const index = items.indexOf(document.activeElement as HTMLElement);
    const move = (next: number) => {
      event.preventDefault();
      items[(next + items.length) % items.length]?.focus();
    };
    if (event.key === 'Escape') {
      event.preventDefault();
      close();
    } else if (event.key === 'Tab') {
      setOpen(false);
    } else if (event.key === 'ArrowDown') move(index + 1);
    else if (event.key === 'ArrowUp') move(index - 1);
    else if (event.key === 'Home') move(0);
    else if (event.key === 'End') move(items.length - 1);
  };

  const signOut = () => {
    logout.mutate(undefined, {
      onSuccess: (result) => {
        const next = safeExternalUrl(result.redirectUrl);
        // "signedOut": the sign-in page does not send the browser straight back to
        // single sign-on when it redirects automatically.
        if (next) window.location.assign(next);
        else void navigate('/login?signedOut=1', { replace: true });
      },
      onError: () => void navigate('/login?signedOut=1', { replace: true }),
    });
  };

  const chooseTheme = (choice: ThemeChoice) => {
    if (choice === 'auto') forgetTheme(branding.defaultTheme);
    else applyTheme(choice, true);
  };
  const currentChoice: ThemeChoice = stored ?? 'auto';
  const role = user.isPlatformAdmin ? 'Platform admin' : 'User';

  return (
    <div ref={rootRef} className="relative">
      <button
        ref={buttonRef}
        type="button"
        data-testid="current-user"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={`Account menu, ${user.displayName}`}
        title={user.displayName}
        onClick={() => {
          setOpen((value) => !value);
        }}
        className="flex items-center gap-2 rounded-full p-0.5 text-sm hover:bg-accent focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none sm:rounded-md sm:py-1 sm:pr-2 sm:pl-1"
      >
        <Avatar name={user.displayName} />
        <span className="hidden max-w-40 truncate font-medium sm:inline">{user.displayName}</span>
        <ChevronDown
          aria-hidden
          className={cn(
            'hidden size-4 text-muted-foreground transition-transform sm:block',
            open && 'rotate-180',
          )}
        />
      </button>
      {open && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label="Account"
          data-testid="user-menu"
          onKeyDown={onMenuKeyDown}
          className="absolute top-full right-0 z-40 mt-2 w-72 rounded-lg border bg-background p-1 text-foreground shadow-lg"
        >
          <div className="flex items-center gap-3 px-2 py-2.5">
            <Avatar name={user.displayName} large />
            <div className="min-w-0">
              <div className="truncate font-medium" title={user.displayName}>
                {user.displayName}
              </div>
              <div
                className="truncate text-xs text-muted-foreground"
                title={user.email ?? user.username}
              >
                {user.email ?? user.username}
              </div>
            </div>
          </div>
          <dl className="mx-2 mb-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 rounded-md bg-muted/50 px-3 py-2 text-xs">
            <dt className="text-muted-foreground">Access</dt>
            <dd className="flex items-center gap-1 font-medium">
              {user.isPlatformAdmin ? (
                <ShieldCheck aria-hidden className="size-3.5" />
              ) : (
                <UserRound aria-hidden className="size-3.5" />
              )}
              {role}
            </dd>
            <dt className="text-muted-foreground">Sign-in</dt>
            <dd className="font-medium">{PROVIDER_LABEL[user.provider]}</dd>
            {user.email && (
              <>
                <dt className="text-muted-foreground">Username</dt>
                <dd className="truncate font-medium" title={user.username}>
                  {user.username}
                </dd>
              </>
            )}
          </dl>
          <div role="separator" className="-mx-1 my-1 h-px bg-border" />
          <div role="group" aria-label="Theme" className="px-2 py-1.5">
            <div className="mb-1.5 text-xs text-muted-foreground">Theme</div>
            <div className="grid grid-cols-3 gap-1 rounded-md bg-muted/60 p-0.5">
              {THEME_CHOICES.map((choice) => {
                const checked = currentChoice === choice.value;
                const Icon = choice.icon;
                return (
                  <button
                    key={choice.value}
                    type="button"
                    role="menuitemradio"
                    aria-checked={checked}
                    title={choice.title}
                    onClick={() => {
                      chooseTheme(choice.value);
                    }}
                    className={cn(
                      'flex items-center justify-center gap-1.5 rounded px-2 py-1 text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring/50',
                      checked
                        ? 'bg-background font-medium shadow-sm'
                        : 'text-muted-foreground hover:text-foreground',
                    )}
                  >
                    <Icon aria-hidden className="size-3.5" />
                    {choice.label}
                  </button>
                );
              })}
            </div>
            <span className="sr-only" aria-live="polite">
              {`Showing the ${theme} theme`}
            </span>
          </div>
          {user.provider !== 'dev' && (
            <div role="separator" className="-mx-1 my-1 h-px bg-border" />
          )}
          {user.provider === 'local' && (
            <button
              type="button"
              role="menuitem"
              className={itemClass}
              onClick={() => {
                close(false);
                void navigate('/change-password');
              }}
            >
              <KeyRound aria-hidden className="size-4 text-muted-foreground" />
              Change password
            </button>
          )}
          {user.provider !== 'dev' && (
            <button
              type="button"
              role="menuitem"
              className={itemClass}
              disabled={logout.isPending}
              onClick={signOut}
            >
              <LogOut aria-hidden className="size-4 text-muted-foreground" />
              Sign out
            </button>
          )}
          {user.provider === 'dev' && (
            <p className="px-2 py-1.5 text-xs text-muted-foreground">
              Development mode: every request is a platform admin.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
