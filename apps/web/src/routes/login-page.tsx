import { LogIn } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Navigate, useNavigate, useSearchParams } from 'react-router';
import { PASSWORD_MAX_LENGTH } from '@vulnfleet/shared';
import { BrandHeading, useBranding } from '@/features/branding/branding';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card';
import { Field, FormError, Input } from '@/components/ui/input';
import { ApiError, errorMessage } from '@/lib/api';
import { useAuthConfig, useCurrentUser, useLogin } from '@/features/auth/queries';

const SSO_ERRORS: Record<string, string> = {
  sso_failed: 'Single sign-on did not complete. Please try again.',
  sso_denied: 'Your account is disabled. Ask a Vulnfleet administrator for access.',
};

/** Only same-site relative paths, as the API does for single sign-on. */
function safeReturnTo(value: string | null): string {
  if (!value?.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/';
  return value;
}

export function LoginPage() {
  const [params] = useSearchParams();
  const returnTo = safeReturnTo(params.get('returnTo'));
  const config = useAuthConfig();
  const branding = useBranding();
  const me = useCurrentUser();
  const login = useLogin();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');

  if (me.data)
    return <Navigate to={me.data.mustChangePassword ? '/change-password' : returnTo} replace />;
  if (config.data?.mode === 'dev') return <Navigate to={returnTo} replace />;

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
          {config.isPending && (
            <p role="status" className="text-sm text-muted-foreground">
              Loading sign-in options…
            </p>
          )}
          {config.isError && <FormError message="The API could not be reached." />}
          {config.data?.oidc && (
            // A full-page navigation: the API redirects to the identity provider.
            <a
              className={buttonVariants()}
              href={`/api/v1/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`}
            >
              <LogIn aria-hidden />
              Sign in with {config.data.oidc.displayName}
            </a>
          )}
          {config.data?.oidc && config.data.localLogin && (
            <p className="text-center text-xs text-muted-foreground">or with a local account</p>
          )}
          {config.data?.localLogin && (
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
                variant={config.data.oidc ? 'outline' : 'default'}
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
