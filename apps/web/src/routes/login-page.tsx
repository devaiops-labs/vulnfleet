import { LogIn } from 'lucide-react';
import { useEffect, useState, type SyntheticEvent } from 'react';
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router';
import { PASSWORD_MAX_LENGTH } from '@vulnfleet/shared';
import { BrandHeading, useBranding } from '@/features/branding/branding';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card';
import { Field, FormError, Input } from '@/components/ui/input';
import { ApiError, errorMessage } from '@/lib/api';
import { AuthScreen } from '@/features/auth/auth-screen';
import {
  useAuthConfig,
  useCurrentUser,
  useLogin,
  useSessionExpired,
} from '@/features/auth/queries';

const SSO_ERRORS: Record<string, string> = {
  sso_failed: 'Single sign-on did not complete. Please try again.',
  sso_denied: 'Your account is disabled. Ask a Vulnfleet administrator for access.',
};

/** Only same-site relative paths, as the API does for single sign-on. */
function safeReturnTo(value: string | null): string {
  if (!value?.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/';
  return value;
}

/**
 * Whether this visit may redirect: not when the visitor asked for the local form
 * (/login?local=1, the way in for local admins), sign-in just failed, or they just signed
 * out (signing them in again at once would undo it).
 */
function mayRedirect(params: URLSearchParams): boolean {
  return params.get('local') !== '1' && !params.has('error') && !params.has('signedOut');
}

/** With automatic redirect, the browser goes straight to the identity provider. */
export function shouldRedirectToSso(
  params: URLSearchParams,
  oidc: { autoRedirect: boolean } | null | undefined,
): boolean {
  return oidc?.autoRedirect === true && mayRedirect(params);
}

/** Full-page navigation, so tests can replace it. */
export const browser = {
  assign: (url: string) => {
    window.location.assign(url);
  },
};

export function LoginPage() {
  const [params] = useSearchParams();
  const returnTo = safeReturnTo(params.get('returnTo'));
  const config = useAuthConfig();
  const branding = useBranding();
  const me = useCurrentUser();
  const expired = useSessionExpired();
  const login = useLogin();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const oidc = config.data?.mode === 'session' ? config.data.oidc : null;
  const ssoHref = `/api/v1/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`;
  const redirecting = me.data === null && shouldRedirectToSso(params, oidc);
  // The local form is hidden while single sign-on redirects automatically; it comes back
  // with /login?local=1 (the link below the button) for local admins.
  const showLocalForm =
    config.data?.localLogin === true && (!oidc?.autoRedirect || params.get('local') === '1');

  useEffect(() => {
    if (redirecting) browser.assign(ssoHref);
  }, [redirecting, ssoHref]);

  if (me.data)
    return <Navigate to={me.data.mustChangePassword ? '/change-password' : returnTo} replace />;
  if (config.data?.mode === 'dev') return <Navigate to={returnTo} replace />;

  const localHref = `/login?local=1&returnTo=${encodeURIComponent(returnTo)}`;

  // Until it is known whether to redirect, the form would only flash by.
  if (mayRedirect(params) && (config.isPending || (me.isPending && oidc?.autoRedirect))) {
    return <AuthScreen title="Checking your session…" />;
  }
  if (redirecting) {
    return (
      <AuthScreen
        title="Redirecting to sign-in"
        description={
          expired
            ? 'Your session has expired. Taking you to your organization’s sign-in page; you will come back here afterwards.'
            : 'Taking you to your organization’s sign-in page. You will come back here afterwards.'
        }
        help={
          <div className="grid gap-2">
            <p className="text-muted-foreground">This is taking longer than usual.</p>
            <p className="flex flex-wrap justify-center gap-x-4 gap-y-1">
              <a href={ssoHref} className="font-medium underline underline-offset-4">
                Continue to sign-in
              </a>
              {config.data?.localLogin && (
                <Link
                  to={localHref}
                  className="text-muted-foreground underline-offset-4 hover:underline"
                >
                  Sign in with a local account
                </Link>
              )}
            </p>
          </div>
        }
      />
    );
  }

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    login.mutate(
      { username, password },
      {
        onSuccess: () => {
          setPassword('');
          void navigate(returnTo, { replace: true });
        },
      },
    );
  };

  const ssoError = SSO_ERRORS[params.get('error') ?? ''] ?? null;
  const loginError = login.error
    ? login.error instanceof ApiError && login.error.status === 401
      ? 'Invalid username or password.'
      : errorMessage(login.error)
    : null;

  return (
    <main className="flex min-h-screen items-center justify-center px-4 py-12">
      {/* Wide enough for a company logo, a long name, and a sign-in notice. */}
      <Card className="w-full max-w-md sm:max-w-lg">
        <CardHeader className="gap-5 p-6 pb-4 sm:p-8 sm:pb-5">
          <BrandHeading branding={branding} />
          <div className="grid gap-1.5">
            <h1 className="text-xl font-semibold leading-none">Sign in</h1>
            {branding.tagline && (
              <CardDescription className="[overflow-wrap:anywhere]">
                {branding.tagline}
              </CardDescription>
            )}
          </div>
        </CardHeader>
        <CardContent className="grid gap-4 p-6 pt-0 sm:p-8 sm:pt-0">
          {branding.loginMessage && (
            // Plain text from the branding settings; line breaks kept, never markup.
            <p
              data-testid="login-message"
              className="max-h-48 overflow-y-auto rounded-md border bg-muted/40 p-3 text-sm whitespace-pre-line text-muted-foreground [overflow-wrap:anywhere]"
            >
              {branding.loginMessage}
            </p>
          )}
          <FormError message={ssoError} />
          {expired && !ssoError && (
            <p
              role="status"
              data-testid="session-expired"
              className="rounded-md border bg-muted/40 p-3 text-sm text-muted-foreground"
            >
              Your session has expired. Sign in again to continue.
            </p>
          )}
          {config.isPending && (
            <p role="status" className="text-sm text-muted-foreground">
              Loading sign-in options…
            </p>
          )}
          {config.isError && <FormError message="The API could not be reached." />}
          {oidc && (
            // A full-page navigation: the API redirects to the identity provider.
            <a className={buttonVariants()} href={ssoHref}>
              <LogIn aria-hidden />
              <span className="[overflow-wrap:anywhere]">{oidc.buttonLabel}</span>
            </a>
          )}
          {oidc && showLocalForm && (
            <p className="text-center text-xs text-muted-foreground">or with a local account</p>
          )}
          {oidc?.autoRedirect && !showLocalForm && config.data?.localLogin && (
            <Link
              to={localHref}
              className="text-center text-xs text-muted-foreground underline-offset-4 hover:underline"
            >
              Sign in with a local account
            </Link>
          )}
          {showLocalForm && config.data && (
            <form className="grid gap-3" onSubmit={submit} aria-label="Local account">
              <Field label="Username">
                {(props) => (
                  <Input
                    {...props}
                    name="username"
                    autoComplete="username"
                    required
                    maxLength={255}
                    value={username}
                    onChange={(event) => {
                      setUsername(event.target.value);
                    }}
                  />
                )}
              </Field>
              <Field label="Password">
                {(props) => (
                  <Input
                    {...props}
                    name="password"
                    type="password"
                    autoComplete="current-password"
                    required
                    maxLength={PASSWORD_MAX_LENGTH}
                    value={password}
                    onChange={(event) => {
                      setPassword(event.target.value);
                    }}
                  />
                )}
              </Field>
              <FormError message={loginError} />
              <Button
                type="submit"
                variant={oidc ? 'outline' : 'default'}
                disabled={login.isPending}
              >
                {login.isPending ? 'Signing in…' : 'Sign in'}
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </main>
  );
}
