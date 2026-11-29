import { KeyRound } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Navigate, useNavigate } from 'react-router';
import { PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH } from '@vulnfleet/shared';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card';
import { Field, FormError, Input } from '@/components/ui/input';
import { ApiError, errorMessage } from '@/lib/api';
import { useChangePassword, useCurrentUser, useLogout } from '@/features/auth/queries';

export function ChangePasswordPage() {
  const me = useCurrentUser();
  const change = useChangePassword();
  const logout = useLogout();
  const navigate = useNavigate();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [mismatch, setMismatch] = useState(false);

  if (me.isPending) {
    return (
      <p role="status" className="p-8 text-sm text-muted-foreground">
        Checking your session…
      </p>
    );
  }
  if (me.isError) {
    return me.error instanceof ApiError && me.error.status === 401 ? (
      <Navigate to="/login" replace />
    ) : (
      <FormError message="The API could not be reached." />
    );
  }
  if (me.data.provider !== 'local') return <Navigate to="/" replace />;
  const forced = me.data.mustChangePassword;

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    if (next !== confirm) {
      setMismatch(true);
      return;
    }
    setMismatch(false);
    change.mutate(
      { currentPassword: current, newPassword: next },
      { onSuccess: () => void navigate('/', { replace: true }) },
    );
  };

  return (
    <main className="flex min-h-screen items-center justify-center px-4 py-12">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <div className="flex items-center gap-2">
            <KeyRound className="size-5" aria-hidden />
            <h1 className="text-xl font-semibold leading-none">Change your password</h1>
          </div>
          <CardDescription>
            {forced
              ? 'An administrator set a temporary password for your account. Choose a new one to continue.'
              : 'Your other sessions will be signed out.'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="grid gap-3" onSubmit={submit}>
            <input
              type="text"
              name="username"
              autoComplete="username"
              value={me.data.username}
              readOnly
              hidden
            />
            <Field label="Current password">
              {(props) => (
                <Input
                  {...props}
                  type="password"
                  autoComplete="current-password"
                  required
                  maxLength={PASSWORD_MAX_LENGTH}
                  value={current}
                  onChange={(event) => {
                    setCurrent(event.target.value);
                  }}
                />
              )}
            </Field>
            <Field
              label="New password"
              hint={`At least ${String(PASSWORD_MIN_LENGTH)} characters, different from your username.`}
            >
              {(props) => (
                <Input
                  {...props}
                  type="password"
                  autoComplete="new-password"
                  required
                  minLength={PASSWORD_MIN_LENGTH}
                  maxLength={PASSWORD_MAX_LENGTH}
                  value={next}
                  onChange={(event) => {
                    setNext(event.target.value);
                  }}
                />
              )}
            </Field>
            <Field label="Repeat the new password">
              {(props) => (
                <Input
                  {...props}
                  type="password"
                  autoComplete="new-password"
                  required
                  maxLength={PASSWORD_MAX_LENGTH}
                  value={confirm}
                  onChange={(event) => {
                    setConfirm(event.target.value);
                  }}
                />
              )}
            </Field>
            <FormError
              message={
                mismatch
                  ? 'The new passwords do not match.'
                  : change.error
                    ? errorMessage(change.error)
                    : null
              }
            />
            <Button type="submit" disabled={change.isPending}>
              {change.isPending ? 'Saving…' : 'Change password'}
            </Button>
            {forced ? (
              <Button
                variant="ghost"
                onClick={() => {
                  logout.mutate(undefined, {
                    onSettled: () => void navigate('/login', { replace: true }),
                  });
                }}
              >
                Sign out
              </Button>
            ) : (
              <Button variant="ghost" onClick={() => void navigate(-1)}>
                Cancel
              </Button>
            )}
          </form>
        </CardContent>
      </Card>
    </main>
  );
}
