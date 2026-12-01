import { Plus, Search } from 'lucide-react';
import { Fragment, useState, type SyntheticEvent } from 'react';
import { PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH, type UserDto } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import {
  DataTable,
  Pagination,
  rowClass,
  SortableTh,
  Td,
  Th,
  theadClass,
} from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Field, FormError, Input } from '@/components/ui/input';
import { errorMessage } from '@/lib/api';
import { formatRelative } from '@/lib/format';
import { useCurrentUser } from '@/features/auth/queries';
import { useCreateUser, useResetPassword, useUpdateUser, useUsers } from '@/features/users/queries';
import { useUserAccess } from '@/features/admin/queries';
import { Link } from 'react-router';

function Checkbox({
  label,
  checked,
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className="flex items-center gap-2 text-sm">
      <input
        type="checkbox"
        className="size-4"
        checked={checked}
        onChange={(event) => {
          onChange(event.target.checked);
        }}
      />
      {label}
    </label>
  );
}

function CreateUserForm({ onDone }: { onDone: (message: string) => void }) {
  const create = useCreateUser();
  const [form, setForm] = useState({
    username: '',
    displayName: '',
    email: '',
    password: '',
    isPlatformAdmin: false,
    mustChangePassword: true,
  });
  const set = (patch: Partial<typeof form>) => {
    setForm((current) => ({ ...current, ...patch }));
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    create.mutate(
      { ...form, email: form.email.trim() === '' ? null : form.email.trim() },
      {
        onSuccess: (user) => {
          onDone(`Created local user ${user.username}.`);
        },
      },
    );
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>New local user</CardTitle>
        <CardDescription>
          For people without single sign-on. Share the temporary password through a separate, secure
          channel.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={submit} aria-label="New local user">
          <Field label="Username">
            {(props) => (
              <Input
                {...props}
                required
                autoComplete="off"
                value={form.username}
                onChange={(e) => {
                  set({ username: e.target.value });
                }}
              />
            )}
          </Field>
          <Field label="Display name">
            {(props) => (
              <Input
                {...props}
                required
                value={form.displayName}
                onChange={(e) => {
                  set({ displayName: e.target.value });
                }}
              />
            )}
          </Field>
          <Field label="Email (optional)">
            {(props) => (
              <Input
                {...props}
                type="email"
                value={form.email}
                onChange={(e) => {
                  set({ email: e.target.value });
                }}
              />
            )}
          </Field>
          <Field
            label="Temporary password"
            hint={`At least ${String(PASSWORD_MIN_LENGTH)} characters.`}
          >
            {(props) => (
              <Input
                {...props}
                type="password"
                autoComplete="new-password"
                required
                minLength={PASSWORD_MIN_LENGTH}
                maxLength={PASSWORD_MAX_LENGTH}
                value={form.password}
                onChange={(e) => {
                  set({ password: e.target.value });
                }}
              />
            )}
          </Field>
          <div className="grid gap-2 sm:col-span-2">
            <Checkbox
              label="Must change the password at first sign-in"
              checked={form.mustChangePassword}
              onChange={(value) => {
                set({ mustChangePassword: value });
              }}
            />
            <Checkbox
              label="Platform admin"
              checked={form.isPlatformAdmin}
              onChange={(value) => {
                set({ isPlatformAdmin: value });
              }}
            />
          </div>
          <div className="grid gap-3 sm:col-span-2">
            <FormError message={create.error ? errorMessage(create.error) : null} />
            <div>
              <Button type="submit" disabled={create.isPending}>
                {create.isPending ? 'Creating…' : 'Create user'}
              </Button>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function ResetPasswordForm({ user, onDone }: { user: UserDto; onDone: (message: string) => void }) {
  const reset = useResetPassword();
  const [password, setPassword] = useState('');
  const [mustChange, setMustChange] = useState(true);
  return (
    <form
      className="grid gap-2 sm:max-w-md"
      aria-label={`New password for ${user.username}`}
      onSubmit={(event) => {
        event.preventDefault();
        reset.mutate(
          { id: user.id, input: { password, mustChangePassword: mustChange } },
          {
            onSuccess: () => {
              onDone(`New password set for ${user.username}; their sessions were ended.`);
            },
          },
        );
      }}
    >
      <Field label={`New password for ${user.username}`}>
        {(props) => (
          <Input
            {...props}
            type="password"
            autoComplete="new-password"
            required
            minLength={PASSWORD_MIN_LENGTH}
            maxLength={PASSWORD_MAX_LENGTH}
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
            }}
          />
        )}
      </Field>
      <Checkbox
        label="Must change it at next sign-in"
        checked={mustChange}
        onChange={setMustChange}
      />
      <FormError message={reset.error ? errorMessage(reset.error) : null} />
      <div>
        <Button type="submit" size="sm" disabled={reset.isPending}>
          Set password
        </Button>
      </div>
    </form>
  );
}

function UserAccess({ user }: { user: UserDto }) {
  const access = useUserAccess(user.id);
  if (access.isPending)
    return (
      <p role="status" className="text-sm text-muted-foreground">
        Loading access…
      </p>
    );
  if (access.isError) return <FormError message={errorMessage(access.error)} />;
  const { groups, grants, isPlatformAdmin } = access.data;
  return (
    <div className="grid gap-2 text-sm" aria-label={`Access of ${user.username}`}>
      {isPlatformAdmin && <p>Platform admin: sees every cluster.</p>}
      <p>
        <span className="text-muted-foreground">Groups: </span>
        {groups.length === 0
          ? 'none'
          : groups.map((group, index) => (
              <span key={group.id}>
                {index > 0 && ', '}
                <Link to={`/system/groups/${group.id}`} className="underline underline-offset-4">
                  {group.name}
                </Link>
              </span>
            ))}
      </p>
      <p>
        <span className="text-muted-foreground">Can see: </span>
        {grants.length === 0
          ? isPlatformAdmin
            ? 'everything'
            : 'nothing'
          : grants
              .map((grant) =>
                grant.namespace === null
                  ? `${grant.clusterName} (whole cluster)`
                  : `${grant.clusterName}/${grant.namespace}`,
              )
              .join(', ')}
      </p>
    </div>
  );
}

function UserStatus({ user }: { user: UserDto }) {
  if (user.disabled) return <Badge variant="destructive">Disabled</Badge>;
  if (user.locked) return <Badge variant="destructive">Locked</Badge>;
  if (user.mustChangePassword) return <Badge variant="outline">Must change password</Badge>;
  return <Badge variant="success">Active</Badge>;
}

export function AdminUsersPage() {
  const me = useCurrentUser();
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState('username');
  const [creating, setCreating] = useState(false);
  const [resetting, setResetting] = useState<string | null>(null);
  const [inspecting, setInspecting] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const update = useUpdateUser();
  const users = useUsers({ search: search.trim(), page, sort });

  if (me.data && !me.data.isPlatformAdmin) {
    return <EmptyState>You need the platform admin role to manage users.</EmptyState>;
  }

  const done = (message: string) => {
    setNotice(message);
    setCreating(false);
    setResetting(null);
  };
  const patch = (
    user: UserDto,
    input: Parameters<typeof update.mutate>[0]['input'],
    message: string,
  ) => {
    update.mutate(
      { id: user.id, input },
      {
        onSuccess: () => {
          done(message);
        },
      },
    );
  };

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Users</h1>
          <p className="text-sm text-muted-foreground">
            Local accounts and people who signed in with single sign-on. Groups and per-cluster
            access arrive in a later release; until then only platform admins see data.
          </p>
        </div>
        <Button
          onClick={() => {
            setCreating((value) => !value);
            setNotice(null);
          }}
          aria-expanded={creating}
        >
          <Plus aria-hidden />
          New local user
        </Button>
      </div>

      {creating && <CreateUserForm onDone={done} />}

      <p role="status" className="text-sm text-success empty:hidden">
        {notice}
      </p>
      <FormError message={update.error ? errorMessage(update.error) : null} />

      <form
        role="search"
        className="relative max-w-sm"
        onSubmit={(event) => {
          event.preventDefault();
        }}
      >
        <Search className="absolute top-2.5 left-2.5 size-4 text-muted-foreground" aria-hidden />
        <Input
          aria-label="Search users"
          placeholder="Search by name, username or email"
          className="pl-8"
          value={search}
          onChange={(event) => {
            setSearch(event.target.value);
            setPage(1);
          }}
        />
      </form>

      <QueryState query={users} label="users">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No users match.</EmptyState>
          ) : (
            <div className="grid gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <SortableTh field="username" sort={sort} onSort={setSort}>
                      User
                    </SortableTh>
                    <Th>Sign-in</Th>
                    <Th>Role</Th>
                    <Th>Status</Th>
                    <SortableTh field="lastLoginAt" sort={sort} onSort={setSort} defaultDescending>
                      Last sign-in
                    </SortableTh>
                    <Th className="text-right">Actions</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((user) => {
                    const self = user.id === me.data?.id;
                    return (
                      <Fragment key={user.id}>
                        <tr className={rowClass}>
                          <Td>
                            <div className="font-medium">{user.displayName}</div>
                            <div className="text-xs text-muted-foreground">
                              {user.username}
                              {user.email ? ` · ${user.email}` : ''}
                              {self ? ' · you' : ''}
                            </div>
                          </Td>
                          <Td>{user.provider === 'local' ? 'Local account' : 'Single sign-on'}</Td>
                          <Td>
                            {user.isPlatformAdmin ? (
                              <Badge variant="outline">Platform admin</Badge>
                            ) : (
                              'Viewer'
                            )}
                          </Td>
                          <Td>
                            <UserStatus user={user} />
                          </Td>
                          <Td>{user.lastLoginAt ? formatRelative(user.lastLoginAt) : 'Never'}</Td>
                          <Td>
                            <div className="flex flex-wrap justify-end gap-1">
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={self || update.isPending}
                                onClick={() => {
                                  patch(
                                    user,
                                    { isPlatformAdmin: !user.isPlatformAdmin },
                                    `${user.username} is ${user.isPlatformAdmin ? 'no longer' : 'now'} a platform admin.`,
                                  );
                                }}
                              >
                                {user.isPlatformAdmin ? 'Remove admin' : 'Make admin'}
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={self || update.isPending}
                                onClick={() => {
                                  patch(
                                    user,
                                    { disabled: !user.disabled },
                                    user.disabled
                                      ? `${user.username} can sign in again.`
                                      : `${user.username} is disabled and was signed out.`,
                                  );
                                }}
                              >
                                {user.disabled ? 'Enable' : 'Disable'}
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                aria-expanded={inspecting === user.id}
                                onClick={() => {
                                  setInspecting(inspecting === user.id ? null : user.id);
                                }}
                              >
                                Access
                              </Button>
                              {user.provider === 'local' && (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  aria-expanded={resetting === user.id}
                                  onClick={() => {
                                    setResetting(resetting === user.id ? null : user.id);
                                    setNotice(null);
                                  }}
                                >
                                  Reset password
                                </Button>
                              )}
                            </div>
                          </Td>
                        </tr>
                        {inspecting === user.id && (
                          <tr className="border-b bg-muted/30">
                            <td colSpan={6} className="px-3 py-3">
                              <UserAccess user={user} />
                            </td>
                          </tr>
                        )}
                        {resetting === user.id && (
                          <tr className="border-b bg-muted/30">
                            <td colSpan={6} className="px-3 py-3">
                              <ResetPasswordForm user={user} onDone={done} />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </DataTable>
              <Pagination
                page={data.page}
                pageSize={data.pageSize}
                total={data.total}
                onPage={setPage}
              />
            </div>
          )
        }
      </QueryState>
    </div>
  );
}
