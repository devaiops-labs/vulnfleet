import { Plus, Search } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, Pagination, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Field, FormError, Input } from '@/components/ui/input';
import { errorMessage } from '@/lib/api';
import { formatRelative } from '@/lib/format';
import { useCreateGroup, useGroups } from '@/features/admin/queries';

function CreateGroupForm() {
  const create = useCreateGroup();
  const navigate = useNavigate();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    create.mutate(
      { name, description: description.trim() === '' ? null : description },
      { onSuccess: (group) => void navigate(`/system/groups/${group.id}`) },
    );
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>New group</CardTitle>
        <CardDescription>
          A group gives its members access to whole clusters or to single namespaces.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={submit} aria-label="New group">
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
          <Field label="Description (optional)">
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
            <FormError message={create.error ? errorMessage(create.error) : null} />
            <div>
              <Button type="submit" disabled={create.isPending}>
                Create group
              </Button>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

export function AdminGroupsPage() {
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const groups = useGroups({ search: search.trim(), page });

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Groups</h1>
          <p className="text-sm text-muted-foreground">
            A user sees the union of the grants of all their groups. Without a group, a user who is
            not a platform admin sees nothing.
          </p>
        </div>
        <Button
          aria-expanded={creating}
          onClick={() => {
            setCreating((value) => !value);
          }}
        >
          <Plus aria-hidden />
          New group
        </Button>
      </div>
      {creating && <CreateGroupForm />}
      <form
        role="search"
        className="relative max-w-sm"
        onSubmit={(event) => {
          event.preventDefault();
        }}
      >
        <Search className="absolute top-2.5 left-2.5 size-4 text-muted-foreground" aria-hidden />
        <Input
          aria-label="Search groups"
          placeholder="Search groups"
          className="pl-8"
          value={search}
          onChange={(event) => {
            setSearch(event.target.value);
            setPage(1);
          }}
        />
      </form>
      <QueryState query={groups} label="groups">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No groups yet. Create one to give people access to clusters.</EmptyState>
          ) : (
            <div className="grid gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <Th>Group</Th>
                    <Th className="text-right">Members</Th>
                    <Th className="text-right">Grants</Th>
                    <Th>Updated</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((group) => (
                    <tr key={group.id} className={rowClass}>
                      <Td>
                        <Link
                          to={`/system/groups/${group.id}`}
                          className="font-medium underline-offset-4 hover:underline"
                        >
                          {group.name}
                        </Link>
                        {group.description && (
                          <div
                            className="max-w-md truncate text-xs text-muted-foreground xl:max-w-2xl"
                            title={group.description}
                          >
                            {group.description}
                          </div>
                        )}
                      </Td>
                      <Td className="text-right tabular-nums">{group.memberCount}</Td>
                      <Td className="text-right tabular-nums">{group.grantCount}</Td>
                      <Td>{formatRelative(group.updatedAt)}</Td>
                    </tr>
                  ))}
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
