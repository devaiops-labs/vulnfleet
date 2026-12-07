import { Link, NavLink, Outlet } from 'react-router';
import { footerTextOf } from '@vulnfleet/shared';
import { ThemeToggle } from '@/components/theme-toggle';
import { useCurrentUser } from '@/features/auth/queries';
import { RequireAuth } from '@/features/auth/require-auth';
import { BrandMark, useBranding } from '@/features/branding/branding';
import { UserMenu } from '@/features/auth/user-menu';

const NAV = [
  { to: '/', label: 'Overview' },
  { to: '/findings', label: 'Findings' },
  { to: '/vulnerabilities', label: 'Vulnerabilities' },
  { to: '/images', label: 'Images' },
] as const;

const navClass = ({ isActive }: { isActive: boolean }) =>
  `rounded-md px-2.5 py-1.5 ${isActive ? 'bg-accent font-medium text-foreground shadow-[inset_0_-2px_0_var(--primary)]' : 'text-muted-foreground hover:text-foreground'}`;

export function AppLayout() {
  const me = useCurrentUser();
  const branding = useBranding();
  // Part of the branding (System > Settings > Branding): custom text, the default, or none.
  const footer = footerTextOf(branding);
  return (
    <div className="flex min-h-screen flex-col">
      <header className="border-b">
        <div className="flex h-14 w-full items-center gap-4 px-4 sm:px-6 lg:px-8">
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
          <nav
            aria-label="Main"
            className="ml-4 flex min-w-0 items-center gap-1 overflow-x-auto text-sm whitespace-nowrap"
          >
            {NAV.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.to === '/'} className={navClass}>
                {item.label}
              </NavLink>
            ))}
            {me.data?.isPlatformAdmin && (
              <>
                <span aria-hidden className="mx-1 h-4 w-px bg-border" />
                {/* Clusters, users, groups, audit, and settings: side menu inside. */}
                <NavLink to="/system" className={navClass}>
                  System
                </NavLink>
              </>
            )}
          </nav>
          <div className="ml-auto flex shrink-0 items-center gap-2">
            <UserMenu />
            <ThemeToggle />
          </div>
        </div>
      </header>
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
  );
}
