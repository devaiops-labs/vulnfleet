import {
  EyeOff,
  KeyRound,
  Mail,
  Palette,
  ScrollText,
  Server,
  SlidersHorizontal,
  Users,
  UsersRound,
  type LucideIcon,
} from 'lucide-react';
import { NavLink, Outlet } from 'react-router';
import { useCurrentUser } from '@/features/auth/queries';
import { cn } from '@/lib/utils';

interface SystemNavItem {
  to: string;
  label: string;
  icon: LucideIcon;
}

/** Side menu of the System area. Settings groups the installation-wide options. */
export const SYSTEM_NAV: readonly { title?: string; items: readonly SystemNavItem[] }[] = [
  {
    items: [
      { to: '/system/clusters', label: 'Clusters', icon: Server },
      { to: '/system/users', label: 'Users', icon: Users },
      { to: '/system/groups', label: 'Groups', icon: UsersRound },
      { to: '/system/audit', label: 'Audit', icon: ScrollText },
    ],
  },
  {
    title: 'Settings',
    items: [
      { to: '/system/settings/branding', label: 'Branding', icon: Palette },
      { to: '/system/settings/severities', label: 'Severity levels', icon: SlidersHorizontal },
      { to: '/system/settings/suppressions', label: 'Suppressions', icon: EyeOff },
      { to: '/system/settings/sso', label: 'Single sign on', icon: KeyRound },
      { to: '/system/settings/email', label: 'Email', icon: Mail },
    ],
  },
];

const itemClass = ({ isActive }: { isActive: boolean }) =>
  cn(
    'flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm whitespace-nowrap',
    isActive
      ? 'bg-accent font-medium text-foreground shadow-[inset_2px_0_0_var(--primary)]'
      : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
  );

/**
 * Administration of the installation, for platform admins: clusters, users, groups,
 * audit, and settings, behind one entry of the main menu and a side menu.
 */
export function SystemLayout() {
  const me = useCurrentUser();
  if (!me.data?.isPlatformAdmin) {
    return (
      <div className="grid gap-2">
        <h1 className="text-2xl font-semibold tracking-tight">System</h1>
        <p role="alert" className="text-sm text-muted-foreground">
          Only platform admins can open the System area.
        </p>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-6 lg:flex-row lg:gap-8">
      <aside className="lg:w-56 lg:shrink-0">
        <nav
          aria-label="System"
          className="flex gap-4 overflow-x-auto pb-2 lg:sticky lg:top-6 lg:flex-col lg:gap-5 lg:overflow-visible lg:pb-0"
        >
          {SYSTEM_NAV.map((section, index) => (
            <div
              key={section.title ?? index}
              className="flex shrink-0 flex-col gap-1 border-l pl-4 first:border-l-0 first:pl-0 lg:border-l-0 lg:pl-0"
            >
              {section.title && (
                <h2 className="hidden px-2.5 text-xs font-medium tracking-wide text-muted-foreground uppercase lg:block">
                  {section.title}
                </h2>
              )}
              <ul className="flex gap-1 lg:flex-col">
                {section.items.map((item) => (
                  <li key={item.to}>
                    <NavLink to={item.to} className={itemClass}>
                      <item.icon aria-hidden className="size-4" />
                      {item.label}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
      </aside>
      <div className="min-w-0 flex-1">
        <Outlet />
      </div>
    </div>
  );
}
