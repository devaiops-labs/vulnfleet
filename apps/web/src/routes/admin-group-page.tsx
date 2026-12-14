import { ArrowLeft } from 'lucide-react';
import { useId, useState, type SyntheticEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import type { GroupDetailDto } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import { errorMessage } from '@/lib/api';
import { formatRelative } from '@/lib/format';
import {
  useAddGrant,
  useAddMember,
  useAdminClusters,
  useDeleteGroup,
  useGroup,
  useRemoveGrant,
  useRemoveMember,
  useUpdateGroup,
} from '@/features/admin/queries';
import { useFilterOptions } from '@/features/dashboard/queries';
import { useUsers } from '@/features/users/queries';

const selectClass =
  'h-9 w-full rounded-md border bg-background px-3 text-sm outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50';

function GroupSettings({ group }: { group: GroupDetailDto }) {
  const update = useUpdateGroup();
  const remove = useDeleteGroup();
  const navigate = useNavigate();
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description ?? '');
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    update.mutate({
      id: group.id,
      input: { name, description: description.trim() === '' ? null : description },
    });
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Settings</CardTitle>
      </CardHeader>
      <CardContent>
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={submit} aria-label="Group settings">
          <Field label="Name">
            {(props) => (
              <Input
                {...props}
                required
                maxLength={100}
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                }}
              />
            )}
          </Field>
          <Field label="Description">
            {(props) => (
              <Input
                {...props}
                maxLength={500}
                value={description}
                onChange={(e) => {
                  setDescription(e.target.value);
                }}
              />
            )}
          </Field>
          <div className="grid gap-3 sm:col-span-2">
            <FormError
              message={
                update.error
                  ? errorMessage(update.error)
                  : remove.error
                    ? errorMessage(remove.error)
                    : null
              }
            />
            <div className="flex flex-wrap justify-between gap-2">
              <Button type="submit" variant="outline" disabled={update.isPending}>
                Save
              </Button>
              <ConfirmButton
                confirmLabel="Delete group and its grants"
                disabled={remove.isPending}
                onConfirm={() => {
                  remove.mutate(group.id, {
                    onSuccess: () => void navigate('/system/groups', { replace: true }),
                  });
                }}
              >
                Delete group
              </ConfirmButton>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function Members({ group }: { group: GroupDetailDto }) {
  const [search, setSearch] = useState('');
  const users = useUsers({ search: search.trim(), page: 1, sort: 'username' });
  const add = useAddMember();
  const remove = useRemoveMember();
  const memberIds = new Set(group.members.map((member) => member.userId));
  const candidates = search.trim()
    ? (users.data?.items ?? []).filter((user) => !memberIds.has(user.id)).slice(0, 8)
    : [];

  return (
    <Card>
      <CardHeader>
        <CardTitle>Members</CardTitle>
        <CardDescription>
          Local and single sign-on users. Single sign-on users appear after their first sign-in.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <div className="grid gap-2">
          <Input
            aria-label="Find a user to add"
            placeholder="Find a user to add by name, username or email"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
            }}
          />
          {candidates.length > 0 && (
            <ul className="grid gap-1" aria-label="Users to add">
              {candidates.map((user) => (
                <li key={user.id} className="flex items-center justify-between gap-2 text-sm">
                  <span>
                    {user.displayName}{' '}
                    <span className="text-muted-foreground">({user.username})</span>
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={add.isPending}
                    onClick={() => {
                      add.mutate(
                        { groupId: group.id, userId: user.id },
                        {
                          onSuccess: () => {
                            setSearch('');
                          },
                        },
                      );
                    }}
                  >
                    Add {user.username}
                  </Button>
                </li>
              ))}
            </ul>
          )}
          <FormError
            message={
              add.error ? errorMessage(add.error) : remove.error ? errorMessage(remove.error) : null
            }
          />
        </div>
        {group.members.length === 0 ? (
          <EmptyState>No members yet.</EmptyState>
        ) : (
          <DataTable>
            <thead className={theadClass}>
              <tr>
                <Th>User</Th>
                <Th>Sign-in</Th>
                <Th>Added</Th>
                <Th className="text-right">Actions</Th>
              </tr>
            </thead>
            <tbody>
              {group.members.map((member) => (
                <tr key={member.userId} className={rowClass}>
                  <Td>
                    <div className="font-medium">{member.displayName}</div>
                    <div className="text-xs text-muted-foreground">{member.username}</div>
                  </Td>
                  <Td>
                    {member.provider === 'local' ? 'Local account' : 'Single sign-on'}
                    {member.disabled && (
                      <Badge variant="destructive" className="ml-2">
                        Disabled
                      </Badge>
                    )}
                  </Td>
                  <Td>{formatRelative(member.addedAt)}</Td>
                  <Td className="text-right">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={remove.isPending}
                      onClick={() => {
                        remove.mutate({ groupId: group.id, userId: member.userId });
                      }}
                    >
                      Remove {member.username}
                    </Button>
                  </Td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        )}
      </CardContent>
    </Card>
  );
}

function Grants({ group }: { group: GroupDetailDto }) {
  const clusters = useAdminClusters({ page: 1, pageSize: 200 });
  const options = useFilterOptions();
  const add = useAddGrant();
  const remove = useRemoveGrant();
  const [clusterId, setClusterId] = useState('');
  const [namespace, setNamespace] = useState('');
  const listId = useId();
  const knownNamespaces = (options.data?.namespaces ?? [])
    .filter((item) => item.clusterId === clusterId && item.namespace !== '')
    .map((item) => item.namespace);

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    const trimmed = namespace.trim();
    add.mutate(
      { groupId: group.id, input: { clusterId, namespace: trimmed === '' ? null : trimmed } },
      {
        onSuccess: () => {
          setNamespace('');
        },
      },
    );
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Grants</CardTitle>
        <CardDescription>
          A whole-cluster grant includes cluster-scoped reports (nodes, control plane). A namespace
          grant is valid before the namespace has any report.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {/* Top-aligned: the Namespace hint below its input must not push its label up. The
            button skips the label row (20px line + 6px gap) to line up with the controls. */}
        <form
          className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-start"
          onSubmit={submit}
          aria-label="New grant"
        >
          <Field label="Cluster">
            {(props) => (
              <select
                {...props}
                className={selectClass}
                required
                value={clusterId}
                onChange={(e) => {
                  setClusterId(e.target.value);
                }}
              >
                <option value="">Select a cluster</option>
                {clusters.data?.items.map((cluster) => (
                  <option key={cluster.id} value={cluster.id}>
                    {cluster.displayName} ({cluster.name})
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Namespace" hint="Leave empty for the whole cluster.">
            {(props) => (
              <Input
                {...props}
                list={listId}
                placeholder="Whole cluster"
                value={namespace}
                onChange={(e) => {
                  setNamespace(e.target.value);
                }}
              />
            )}
          </Field>
          <datalist id={listId}>
            {knownNamespaces.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
          <Button
            type="submit"
            disabled={add.isPending || clusterId === ''}
            className="sm:mt-[26px]"
          >
            Add grant
          </Button>
        </form>
        <FormError
          message={
            add.error ? errorMessage(add.error) : remove.error ? errorMessage(remove.error) : null
          }
        />
        {group.grants.length === 0 ? (
          <EmptyState>No grants: members of this group see nothing through it.</EmptyState>
        ) : (
          <DataTable>
            <thead className={theadClass}>
              <tr>
                <Th>Cluster</Th>
                <Th>Scope</Th>
                <Th>Added</Th>
                <Th className="text-right">Actions</Th>
              </tr>
            </thead>
            <tbody>
              {group.grants.map((grant) => {
                const label = `${grant.clusterName}/${grant.namespace ?? '*'}`;
                return (
                  <tr key={grant.id} className={rowClass}>
                    <Td>
                      <div className="font-medium">{grant.clusterDisplayName}</div>
                      <div className="text-xs text-muted-foreground">{grant.clusterName}</div>
                    </Td>
                    <Td>
                      {grant.namespace === null ? (
                        <Badge variant="outline">Whole cluster</Badge>
                      ) : (
                        <span className="font-mono text-xs">{grant.namespace}</span>
                      )}
                    </Td>
                    <Td>{formatRelative(grant.createdAt)}</Td>
                    <Td className="text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        aria-label={`Remove grant ${label}`}
                        disabled={remove.isPending}
                        onClick={() => {
                          remove.mutate({ groupId: group.id, grantId: grant.id });
                        }}
                      >
                        Remove
                      </Button>
                    </Td>
                  </tr>
                );
              })}
            </tbody>
          </DataTable>
        )}
      </CardContent>
    </Card>
  );
}

export function AdminGroupPage() {
  const { id = '' } = useParams();
  const group = useGroup(id);
  return (
    <div className="grid gap-6">
      <Link
        to="/system/groups"
        className="inline-flex items-center gap-1 justify-self-start text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft className="size-4" aria-hidden />
        Groups
      </Link>
      <QueryState query={group} label="the group">
        {(data) => (
          <>
            <div>
              <h1 className="text-2xl font-semibold tracking-tight">{data.name}</h1>
              {data.description && (
                <p className="text-sm text-muted-foreground">{data.description}</p>
              )}
            </div>
            <Grants group={data} />
            <Members group={data} />
            <GroupSettings key={data.updatedAt} group={data} />
          </>
        )}
      </QueryState>
    </div>
  );
}
