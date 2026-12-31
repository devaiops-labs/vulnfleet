import { Plus } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Link } from 'react-router';
import type { ApiTokenDto, CreatedApiTokenDto } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { CodeBlock } from '@/components/ui/code-block';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import { useGroups } from '@/features/admin/queries';
import { useApiTokens, useCreateApiToken, useDeleteApiToken } from '@/features/settings/queries';
import { errorMessage } from '@/lib/api';
import { formatDateTime, formatRelative } from '@/lib/format';

const LIFETIMES = [30, 90, 180, 365] as const;
const DAY_MS = 86_400_000;

function CreateTokenForm({
  onCreated,
  onCancel,
}: {
  onCreated: (token: CreatedApiTokenDto) => void;
  onCancel: () => void;
}) {
  const create = useCreateApiToken();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [days, setDays] = useState<number>(90);
  const [access, setAccess] = useState<'groups' | 'all'>('groups');
  const [groupIds, setGroupIds] = useState<string[]>([]);
  const [search, setSearch] = useState('');
  const groups = useGroups({ search: search.trim(), page: 1 });

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    create.mutate(
      {
        name: name.trim(),
        description: description.trim() === '' ? null : description.trim(),
        allClusters: access === 'all',
        groupIds: access === 'all' ? [] : groupIds,
        expiresAt: new Date(Date.now() + days * DAY_MS).toISOString(),
      },
      { onSuccess: onCreated },
    );
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>New API token</CardTitle>
        <CardDescription>
          Name it after what will use it: the name appears in the audit log with every export.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form className="grid gap-4" onSubmit={submit} aria-label="New API token">
          <div className="grid gap-3 md:grid-cols-[minmax(0,16rem)_minmax(0,10rem)_minmax(0,1fr)]">
            <Field label="Name">
              {(props) => (
                <Input
                  {...props}
                  required
                  maxLength={100}
                  placeholder="grafana"
                  autoComplete="off"
                  value={name}
                  onChange={(event) => {
                    setName(event.target.value);
                  }}
                />
              )}
            </Field>
            <Field label="Expires in">
              {(props) => (
                <select
                  {...props}
                  className="h-9 w-full rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring"
                  value={days}
                  onChange={(event) => {
                    setDays(Number(event.target.value));
                  }}
                >
                  {LIFETIMES.map((value) => (
                    <option key={value} value={value}>
                      {value} days
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <Field label="Description (optional)">
              {(props) => (
                <Input
                  {...props}
                  maxLength={500}
                  placeholder="Weekly export to the security dashboard"
                  value={description}
                  onChange={(event) => {
                    setDescription(event.target.value);
                  }}
                />
              )}
            </Field>
          </div>
          <fieldset className="grid gap-3 rounded-md border p-4">
            <legend className="px-1 text-sm font-medium">What it can read</legend>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="radio"
                name="access"
                className="mt-1"
                checked={access === 'groups'}
                onChange={() => {
                  setAccess('groups');
                }}
              />
              <span>
                What these groups are granted
                <span className="block text-xs text-muted-foreground">
                  Changing the grants of a group changes the token at the next request.
                </span>
              </span>
            </label>
            {access === 'groups' && (
              <div className="grid gap-2 pl-6">
                <Input
                  aria-label="Search groups"
                  placeholder="Search groups"
                  className="max-w-sm"
                  value={search}
                  onChange={(event) => {
                    setSearch(event.target.value);
                  }}
                />
                <QueryState query={groups} label="groups">
                  {(data) =>
                    data.items.length === 0 ? (
                      <p className="text-sm text-muted-foreground">
                        {search ? 'No groups match.' : 'No groups yet. '}
                        {!search && (
                          <Link to="/system/groups" className="underline underline-offset-4">
                            Create one
                          </Link>
                        )}
                      </p>
                    ) : (
                      <ul
                        aria-label="Groups"
                        className="grid max-h-56 gap-1 overflow-y-auto sm:grid-cols-2 xl:grid-cols-3"
                      >
                        {data.items.map((group) => (
                          <li key={group.id}>
                            <label className="flex items-center gap-2 rounded-md px-2 py-1 text-sm hover:bg-accent">
                              <input
                                type="checkbox"
                                checked={groupIds.includes(group.id)}
                                onChange={(event) => {
                                  const { checked } = event.target;
                                  setGroupIds((current) =>
                                    checked
                                      ? [...current, group.id]
                                      : current.filter((id) => id !== group.id),
                                  );
                                }}
                              />
                              <span className="truncate" title={group.name}>
                                {group.name}
                              </span>
                            </label>
                          </li>
                        ))}
                      </ul>
                    )
                  }
                </QueryState>
                <p className="text-xs text-muted-foreground" role="status">
                  {groupIds.length} selected
                </p>
              </div>
            )}
            <label className="flex items-start gap-2 text-sm">
              <input
                type="radio"
                name="access"
                className="mt-1"
                checked={access === 'all'}
                onChange={() => {
                  setAccess('all');
                }}
              />
              <span>
                Every cluster
                <span className="block text-xs text-muted-foreground">
                  Including clusters registered later. Never the System area.
                </span>
              </span>
            </label>
          </fieldset>
          <FormError message={create.error ? errorMessage(create.error) : null} />
          <div className="flex gap-2">
            <Button
              type="submit"
              disabled={create.isPending || (access === 'groups' && groupIds.length === 0)}
            >
              Create token
            </Button>
            <Button type="button" variant="outline" onClick={onCancel}>
              Cancel
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

/** The only moment the token is visible. */
function NewToken({ token, onDone }: { token: CreatedApiTokenDto; onDone: () => void }) {
  return (
    <section
      aria-label={`Token ${token.name}`}
      className="grid min-w-0 gap-4 rounded-lg border border-success/50 p-4"
    >
      <div className="grid gap-1">
        <h2 className="text-lg font-semibold">Copy the token “{token.name}” now</h2>
        <p className="text-sm text-muted-foreground">
          It is not shown again. Keep it in a secret manager; if it leaks, delete it here and create
          another one.
        </p>
      </div>
      <CodeBlock title="Token" label="API token" code={token.token} />
      <CodeBlock
        title="Example"
        label="example request"
        code={`export VULNFLEET_TOKEN='<the token>'\ncurl -fsS -H "Authorization: Bearer $VULNFLEET_TOKEN" \\\n  ${window.location.origin}/api/v1/overview`}
      />
      <div>
        <Button onClick={onDone}>I have copied it</Button>
      </div>
    </section>
  );
}

function TokenRow({ token }: { token: ApiTokenDto }) {
  const remove = useDeleteApiToken();
  return (
    <tr className={rowClass}>
      <Td>
        <div className="font-medium">{token.name}</div>
        <div className="font-mono text-xs text-muted-foreground">{token.hint}…</div>
        {token.description && (
          <div className="max-w-md whitespace-normal text-xs text-muted-foreground">
            {token.description}
          </div>
        )}
      </Td>
      <Td>
        {token.allClusters ? (
          <Badge variant="outline">Every cluster</Badge>
        ) : token.groups.length === 0 ? (
          <span className="text-muted-foreground" title="Its groups were deleted">
            Nothing
          </span>
        ) : (
          <div className="flex max-w-xs flex-wrap gap-1">
            {token.groups.map((group) => (
              <Link key={group.id} to={`/system/groups/${group.id}`}>
                <Badge variant="outline" className="hover:bg-accent">
                  {group.name}
                </Badge>
              </Link>
            ))}
          </div>
        )}
      </Td>
      <Td>
        {token.active ? (
          <>
            <div className="whitespace-nowrap">{formatDateTime(token.expiresAt)}</div>
            <div className="text-xs text-muted-foreground">{formatRelative(token.expiresAt)}</div>
          </>
        ) : (
          <Badge variant="destructive">Expired</Badge>
        )}
      </Td>
      <Td>
        {token.lastUsedAt ? (
          formatRelative(token.lastUsedAt)
        ) : (
          <span className="text-muted-foreground">Never</span>
        )}
      </Td>
      <Td>
        <div>{token.createdBy ?? 'unknown'}</div>
        <div className="text-xs text-muted-foreground">{formatRelative(token.createdAt)}</div>
      </Td>
      <Td className="text-right">
        <ConfirmButton
          confirmLabel={`Delete ${token.name}`}
          disabled={remove.isPending}
          onConfirm={() => {
            remove.mutate(token.id);
          }}
        >
          Delete
        </ConfirmButton>
      </Td>
    </tr>
  );
}

/** Read-only API tokens for automation (docs/adr/0026). */
export function SettingsApiTokensPage() {
  const tokens = useApiTokens();
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<CreatedApiTokenDto | null>(null);
  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="grid gap-1">
          <h1 className="text-2xl font-semibold tracking-tight">API tokens</h1>
          <p className="max-w-3xl text-sm text-muted-foreground">
            Read-only access to the reports for scripts, dashboards, and pipelines. A token can list
            and export what it is granted. It cannot change anything or open the System area.
          </p>
        </div>
        <Button
          aria-expanded={creating}
          onClick={() => {
            setCreated(null);
            setCreating((value) => !value);
          }}
        >
          <Plus aria-hidden />
          New token
        </Button>
      </div>
      {creating && (
        <CreateTokenForm
          onCreated={(token) => {
            setCreated(token);
            setCreating(false);
          }}
          onCancel={() => {
            setCreating(false);
          }}
        />
      )}
      {created && (
        <NewToken
          token={created}
          onDone={() => {
            setCreated(null);
          }}
        />
      )}
      <QueryState query={tokens} label="API tokens">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No API tokens.</EmptyState>
          ) : (
            <DataTable>
              <thead className={theadClass}>
                <tr>
                  <Th>Token</Th>
                  <Th>Can read</Th>
                  <Th>Expires</Th>
                  <Th>Last used</Th>
                  <Th>Created by</Th>
                  <Th className="text-right">
                    <span className="sr-only">Actions</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((token) => (
                  <TokenRow key={token.id} token={token} />
                ))}
              </tbody>
            </DataTable>
          )
        }
      </QueryState>
    </div>
  );
}
