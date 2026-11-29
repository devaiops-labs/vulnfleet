import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router';
import { ApiError } from '@/lib/api';
import { useCurrentUser } from './queries';

/** Path of the login page that brings the user back here afterwards. */
export function loginPath(pathname: string, search: string): string {
  const returnTo = `${pathname}${search}`;
  return returnTo === '/' ? '/login' : `/login?returnTo=${encodeURIComponent(returnTo)}`;
}

/**
 * Renders its children for a signed-in user. Not signed in: to the login page.
 * A local user with a pending password change: to the change-password page.
 */
export function RequireAuth({ children }: { children: ReactNode }) {
  const me = useCurrentUser();
  const location = useLocation();
  if (me.isPending) {
    return (
      <p role="status" className="py-8 text-sm text-muted-foreground">
        Checking your session…
      </p>
    );
  }
  if (me.isError) {
    if (me.error instanceof ApiError && me.error.status === 401) {
      return <Navigate to={loginPath(location.pathname, location.search)} replace />;
    }
    return (
      <p
        role="alert"
        className="rounded-md border border-destructive/40 p-4 text-sm text-destructive"
      >
        The API could not be reached.
      </p>
    );
  }
  if (me.data.mustChangePassword) return <Navigate to="/change-password" replace />;
  return <>{children}</>;
}
