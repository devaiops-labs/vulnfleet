import { Pencil, Plus, Search } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import type { NamespaceExclusionDto } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import { useFilterOptions } from '@/features/dashboard/queries';
import {
  useCreateNamespaceExclusion,
  useDeleteNamespaceExclusion,
  useNamespaceExclusions,
  useUpdateNamespaceExclusion,
} from '@/features/settings/queries';
import { errorMessage } from '@/lib/api';
import { formatRelative } from '@/lib/format';

const ALL_CLUSTERS = '*';
export const selectClass =
  'h-9 w-full rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

const labelOf = (exclusion: NamespaceExclusionDto) =>
  `${exclusion.namespace} in ${exclusion.clusterName ?? 'every cluster'}`;

function CreateExclusionForm({ onDone }: { onDone: () => void }) {
  const create = useCreateNamespaceExclusion();
  const options = useFilterOptions();
  const [clusterId, setClusterId] = useState(ALL_CLUSTERS);
  const [namespace, setNamespace] = useState('');
  const [description, setDescription] = useState('');
  // Suggestions: namespaces with reports in the chosen cluster (an excluded one is no
  // longer listed, and any name can be typed, even before it has reports).
  const suggestions = [
    ...new Set(
      (options.data?.namespaces ?? [])
        .filter(
          (n) => n.namespace !== '' && (clusterId === ALL_CLUSTERS || n.clusterId === clusterId),
        )
        .map((n) => n.namespace),
    ),
  ].sort();
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    create.mutate(
      {
        clusterId: clusterId === ALL_CLUSTERS ? null : clusterId,
        namespace: namespace.trim(),
        description: description.trim() === '' ? null : description.trim(),
      },
      { onSuccess: onDone },
    );
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Exclude a namespace</CardTitle>
        <CardDescription>
          Its workloads disappear from every number, list, chart, and export, for everyone, until
          the exclusion is removed. Scans keep being collected, so removing it shows them again.
          Record why in the description: it is kept in the audit log.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 md:grid-cols-[minmax(0,14rem)_minmax(0,14rem)_minmax(0,1fr)]"
          onSubmit={submit}
          aria-label="Exclude a namespace"
        >
          <Field label="Cluster" hint="Every cluster includes clusters registered later.">
            {(props) => (
              <select
                {...props}
                className={selectClass}
                value={clusterId}
                onChange={(event) => {
                  setClusterId(event.target.value);
                }}
              >
                <option value={ALL_CLUSTERS}>Every cluster</option>
                {(options.data?.clusters ?? []).map((cluster) => (
                  <option key={cluster.id} value={cluster.id}>
                    {cluster.displayName}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Namespace" hint="A namespace name, such as kube-system.">
            {(props) => (
              <>
                <Input
                  {...props}
                  required
                  maxLength={63}
                  placeholder="kube-system"
                  list="namespace-exclusion-suggestions"
                  autoComplete="off"
                  value={namespace}
                  onChange={(event) => {
                    setNamespace(event.target.value);
                  }}
                />
                <datalist id="namespace-exclusion-suggestions">
                  {suggestions.map((name) => (
                    <option key={name} value={name} />
                  ))}
                </datalist>
              </>
            )}
          </Field>
          <Field label="Description (optional)" hint="Up to 500 characters.">
            {(props) => (
              <Input
                {...props}
                maxLength={500}
                placeholder="Platform components, patched by the provider"
                value={description}
                onChange={(event) => {
                  setDescription(event.target.value);
                }}
              />
            )}
          </Field>
          <div className="grid gap-3 md:col-span-3">
            <FormError message={create.error ? errorMessage(create.error) : null} />
            <div className="flex gap-2">
              <Button type="submit" disabled={create.isPending}>
                Exclude
              </Button>
              <Button type="button" variant="outline" onClick={onDone}>
                Cancel
              </Button>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function EditExclusionRow({
  exclusion,
  onDone,
}: {
  exclusion: NamespaceExclusionDto;
  onDone: () => void;
}) {
  const update = useUpdateNamespaceExclusion();
  const [description, setDescription] = useState(exclusion.description ?? '');
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    update.mutate(
      { id: exclusion.id, description: description.trim() === '' ? null : description.trim() },
      { onSuccess: onDone },
    );
  };
  return (
    <tr className="border-b bg-muted/30">
      <td colSpan={4} className="px-3 py-3">
        <form
          onSubmit={submit}
          aria-label={`Edit exclusion of ${labelOf(exclusion)}`}
          className="grid gap-3"
        >
          <Field label="Description (optional)">
            {(props) => (
              <Input
                {...props}
                maxLength={500}
                value={description}
                onChange={(event) => {
                  setDescription(event.target.value);
                }}
              />
            )}
          </Field>
          <FormError message={update.error ? errorMessage(update.error) : null} />
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={update.isPending}>
              Save
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={onDone}>
              Cancel
            </Button>
          </div>
        </form>
      </td>
    </tr>
  );
}

function ExclusionRow({
  exclusion,
  onEdit,
}: {
  exclusion: NamespaceExclusionDto;
  onEdit: () => void;
}) {
  const remove = useDeleteNamespaceExclusion();
  return (
    <tr className={rowClass}>
      <Td>
        <span className="font-mono text-sm font-medium">{exclusion.namespace}</span>
      </Td>
      <Td>
        {exclusion.clusterName ?? (
          <Badge variant="outline" title="Including clusters registered later">
            Every cluster
          </Badge>
        )}
      </Td>
      <Td>
        {exclusion.description ? (
          <div className="max-w-md xl:max-w-2xl">{exclusion.description}</div>
        ) : (
          <span className="text-muted-foreground">No description</span>
        )}
        <div className="text-xs text-muted-foreground">
          By {exclusion.createdBy ?? 'unknown'}, {formatRelative(exclusion.createdAt)}
        </div>
      </Td>
      <Td className="text-right">
        <span className="inline-flex gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={onEdit}
            aria-label={`Edit ${labelOf(exclusion)}`}
          >
            <Pencil aria-hidden />
            Edit
          </Button>
          <ConfirmButton
            confirmLabel={`Report ${labelOf(exclusion)} again`}
            disabled={remove.isPending}
            onConfirm={() => {
              remove.mutate(exclusion.id);
            }}
          >
            Delete
          </ConfirmButton>
        </span>
      </Td>
    </tr>
  );
}

/** Namespaces left out of the reports, in one cluster or in all (docs/adr/0018). */
export function NamespaceExclusions() {
  const [search, setSearch] = useState('');
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const exclusions = useNamespaceExclusions({ q: search.trim() || undefined });

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <p className="max-w-3xl text-sm text-muted-foreground">
          Namespaces left out of every number, list, chart, and export, in one cluster or in every
          cluster. Use it for namespaces that are not yours to fix, such as platform components.
        </p>
        <Button
          aria-expanded={creating}
          onClick={() => {
            setCreating((value) => !value);
          }}
        >
          <Plus aria-hidden />
          Exclude a namespace
        </Button>
      </div>
      {creating && (
        <CreateExclusionForm
          onDone={() => {
            setCreating(false);
          }}
        />
      )}
      <form
        role="search"
        className="relative w-full max-w-sm"
        onSubmit={(event) => {
          event.preventDefault();
        }}
      >
        <Search className="absolute top-2.5 left-2.5 size-4 text-muted-foreground" aria-hidden />
        <Input
          aria-label="Search namespace exclusions"
          placeholder="Search by namespace, cluster, or description"
          className="pl-8"
          value={search}
          onChange={(event) => {
            setSearch(event.target.value);
          }}
        />
      </form>
      <QueryState query={exclusions} label="namespace exclusions">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>
              {search
                ? 'No namespace exclusions match.'
                : 'No namespace exclusions. Every namespace is reported.'}
            </EmptyState>
          ) : (
            <DataTable>
              <thead className={theadClass}>
                <tr>
                  <Th>Namespace</Th>
                  <Th>Cluster</Th>
                  <Th>Description</Th>
                  <Th className="text-right">
                    <span className="sr-only">Actions</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((exclusion) =>
                  editing === exclusion.id ? (
                    <EditExclusionRow
                      key={exclusion.id}
                      exclusion={exclusion}
                      onDone={() => {
                        setEditing(null);
                      }}
                    />
                  ) : (
                    <ExclusionRow
                      key={exclusion.id}
                      exclusion={exclusion}
                      onEdit={() => {
                        setEditing(exclusion.id);
                      }}
                    />
                  ),
                )}
              </tbody>
            </DataTable>
          )
        }
      </QueryState>
    </div>
  );
}
