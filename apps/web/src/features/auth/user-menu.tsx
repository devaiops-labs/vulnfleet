import { KeyRound, LogOut, UserRound } from 'lucide-react';
import { useNavigate } from 'react-router';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { safeExternalUrl, useCurrentUser, useLogout } from './queries';

const PROVIDER_LABEL = { local: 'Local account', oidc: 'Single sign-on', dev: 'Development' };

export function UserMenu() {
  const me = useCurrentUser();
  const logout = useLogout();
  const navigate = useNavigate();
  if (!me.data) return null;
  const user = me.data;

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

  return (
    <div className="flex items-center gap-2 text-sm">
      <span className="hidden items-center gap-1.5 sm:flex" data-testid="current-user">
        <UserRound className="size-4 text-muted-foreground" aria-hidden />
        <span className="font-medium">{user.displayName}</span>
        <Badge variant="outline">{PROVIDER_LABEL[user.provider]}</Badge>
        {user.isPlatformAdmin && <Badge variant="outline">Admin</Badge>}
      </span>
      {user.provider === 'local' && (
        <Button
          variant="ghost"
          size="icon"
          aria-label="Change password"
          title="Change password"
          onClick={() => void navigate('/change-password')}
        >
          <KeyRound aria-hidden />
        </Button>
      )}
      {user.provider !== 'dev' && (
        <Button variant="ghost" size="sm" onClick={signOut} disabled={logout.isPending}>
          <LogOut aria-hidden />
          Sign out
        </Button>
      )}
    </div>
  );
}
