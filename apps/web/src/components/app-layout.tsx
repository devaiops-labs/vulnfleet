import { useState } from 'react';
import { ChevronsLeft, ChevronsRight, Menu, X } from 'lucide-react';
import { Link, Outlet } from 'react-router';
import { footerTextOf } from '@vulnfleet/shared';
import { useCurrentUser } from '@/features/auth/queries';
import { RequireAuth } from '@/features/auth/require-auth';
import { BrandMark, useBranding } from '@/features/branding/branding';
import { UserMenu } from '@/features/auth/user-menu';
import { Sidebar } from '@/components/sidebar';
import { cn } from '@/lib/utils';
import { APP_VERSION } from '@/lib/version';

const COLLAPSED_KEY = 'vulnfleet.sideMenu';

function storedCollapsed(): boolean {
  try {
    return window.localStorage.getItem(COLLAPSED_KEY) === 'collapsed';
  } catch {
    return false;
  }
}

/**
 * The header and menu only appear for a signed-in user: until the session is checked, and
 * on the way to the sign-in page, a single full-page screen is shown instead.
 */
export function AppLayout() {
  const me = useCurrentUser();
  if (me.isPending || me.data === null) return <RequireAuth>{null}</RequireAuth>;
  return <AppShell />;
}

function AppShell() {
  const branding = useBranding();
  // Below lg the side menu is a drawer, opened by the menu button and closed on navigation.
  const [menuOpen, setMenuOpen] = useState(false);
  // From lg, the arrow at the bottom collapses the menu to icons; the choice is remembered.
  const [collapsed, setCollapsedState] = useState(storedCollapsed);
  const setCollapsed = (value: boolean) => {
    setCollapsedState(value);
    try {
      window.localStorage.setItem(COLLAPSED_KEY, value ? 'collapsed' : 'expanded');
    } catch {
      // Storage off (private mode): the choice lasts until the page is reloaded.
    }
  };
  // The drawer of small screens always shows the whole menu.
  const iconsOnly = collapsed && !menuOpen;
  // Part of the branding (System > Settings > Branding): custom text, the default, or none.
  const footer = footerTextOf(branding);
  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-30 border-b bg-background">
        <div className="flex h-14 w-full items-center gap-3 px-4 sm:px-6">
          <button
            type="button"
            className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground lg:hidden"
            aria-label={menuOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={menuOpen}
            aria-controls="side-menu"
            onClick={() => {
              setMenuOpen((open) => !open);
            }}
          >
            {menuOpen ? (
              <X aria-hidden className="size-5" />
            ) : (
              <Menu aria-hidden className="size-5" />
            )}
          </button>
          <Link
            to="/"
            className="flex min-w-0 shrink items-center gap-2"
            aria-label={`${branding.productName} home`}
            title={branding.productName}
          >
            <BrandMark branding={branding} />
            {/* Long names are cut with an ellipsis; the full name is in the title. */}
            <span className="max-w-48 truncate font-semibold tracking-tight lg:max-w-xs">
              {branding.productName}
            </span>
          </Link>
          <span className="sr-only" data-testid="tagline">
            {branding.tagline}
          </span>
          <div className="ml-auto flex shrink-0 items-center gap-2">
            <UserMenu />
          </div>
        </div>
      </header>
      <div className="flex min-w-0 flex-1">
        {menuOpen && (
          <div
            aria-hidden
            className="fixed inset-0 top-14 z-20 bg-black/30 lg:hidden"
            onClick={() => {
              setMenuOpen(false);
            }}
          />
        )}
        {/* Side menu (docs/adr/0021): always visible from lg, a drawer below. */}
        <aside
          id="side-menu"
          data-collapsed={iconsOnly ? 'true' : undefined}
          className={cn(
            'fixed top-14 bottom-0 left-0 z-20 w-60 shrink-0 flex-col border-r bg-background',
            'lg:sticky lg:flex lg:h-[calc(100vh-3.5rem)]',
            iconsOnly && 'lg:w-14',
            menuOpen ? 'flex' : 'hidden',
          )}
        >
          <div className={cn('flex-1 overflow-y-auto py-4', iconsOnly ? 'px-2' : 'px-3')}>
            <Sidebar
              collapsed={iconsOnly}
              onExpand={() => {
                setCollapsed(false);
              }}
              onNavigate={() => {
                setMenuOpen(false);
              }}
            />
          </div>
          <div
            className={cn(
              'flex items-center border-t py-2',
              iconsOnly ? 'justify-center' : 'justify-between gap-2 pr-3 pl-4',
            )}
          >
            {!iconsOnly && (
              <span
                data-testid="app-version"
                className="truncate text-xs text-muted-foreground tabular-nums"
                title={`Version ${APP_VERSION}`}
              >
                v{APP_VERSION}
              </span>
            )}
            <button
              type="button"
              aria-label={iconsOnly ? 'Expand menu' : 'Collapse menu'}
              title={iconsOnly ? 'Expand menu' : 'Collapse menu'}
              aria-controls="side-menu"
              aria-expanded={!iconsOnly}
              onClick={() => {
                setCollapsed(!collapsed);
              }}
              className="hidden rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground lg:block"
            >
              {iconsOnly ? (
                <ChevronsRight aria-hidden className="size-4" />
              ) : (
                <ChevronsLeft aria-hidden className="size-4" />
              )}
            </button>
          </div>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <main className="w-full min-w-0 flex-1 px-4 py-8 sm:px-6 lg:px-8">
            <RequireAuth>
              <Outlet />
            </RequireAuth>
          </main>
          {footer && (
            <footer
              data-testid="app-footer"
              className="border-t px-4 py-4 text-center text-xs text-muted-foreground [overflow-wrap:anywhere]"
            >
              {footer}
            </footer>
          )}
        </div>
      </div>
    </div>
  );
}
