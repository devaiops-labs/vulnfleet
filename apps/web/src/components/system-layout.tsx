import { Outlet } from 'react-router';
import { useCurrentUser } from '@/features/auth/queries';

/**
 * Administration of the installation, for platform admins: clusters, users, groups, audit,
 * and settings. Its screens are listed in the System group of the side menu
 * (components/sidebar.tsx).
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
  return <Outlet />;
}
