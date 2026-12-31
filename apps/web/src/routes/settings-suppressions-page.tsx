import { Pencil, Plus, Search } from 'lucide-react';
import { useDeferredValue, useState, type SyntheticEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { SUPPRESSION_MAX_DAYS, SUPPRESSION_STATUSES, type SuppressionDto } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import { useFilterOptions, useImageSuggestions } from '@/features/dashboard/queries';
import { NamespaceExclusions, selectClass } from '@/features/settings/namespace-exclusions';
import {
  useCreateSuppression,
  useDeleteSuppression,
  useSuppressions,
  useUpdateSuppression,
} from '@/features/settings/queries';
import { errorMessage } from '@/lib/api';
import { formatDateTime, formatRelative } from '@/lib/format';

const DAY_MS = 86_400_000;
const STATUS_LABEL: Record<(typeof SUPPRESSION_STATUSES)[number], string> = {
  all: 'All',
  active: 'Active',
  expired: 'Expired',
};

/** "YYYY-MM-DD" in the browser's time zone. */
function localDay(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${String(date.getFullYear())}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/** A suppression lasts through the chosen day, in the browser's time zone. */
export function endOfLocalDay(day: string): string {
  return new Date(`${day}T23:59:59.999`).toISOString();
}

const today = () => localDay(new Date());
const maxDay = () => localDay(new Date(Date.now() + (SUPPRESSION_MAX_DAYS - 1) * DAY_MS));

function ExpiryField({
  value,
  onChange,
  label = 'Valid until',
}: {
  value: string;
  onChange: (value: string) => void;
  label?: string;
}) {
  return (
    <Field label={label} hint="Required. Counted again after the end of this day.">
      {(props) => (
        <Input
          {...props}
          type="date"
          required
          min={today()}
          max={maxDay()}
          value={value}
          onChange={(event) => {
            onChange(event.target.value);
          }}
        />
      )}
    </Field>
  );
}

type Scope = Pick<
  SuppressionDto,
  'clusterId' | 'clusterName' | 'namespace' | 'image' | 'packageName'
>;

/** The parts of a scope that are set; empty when the suppression applies everywhere. */
function scopeParts(scope: Scope): { label: string; value: string }[] {
  return [
    { label: 'Cluster', value: scope.clusterId ? (scope.clusterName ?? scope.clusterId) : null },
    { label: 'Namespace', value: scope.namespace },
    { label: 'Image', value: scope.image },
    { label: 'Package', value: scope.packageName },
  ].filter((part): part is { label: string; value: string } => part.value !== null);
}

/** Names one suppression: a vulnerability can have several, one per scope. */
function nameOf(suppression: SuppressionDto): string {
  const parts = scopeParts(suppression);
  if (parts.length === 0) return suppression.vulnerabilityId;
  const scope = parts.map((part) => `${part.label.toLowerCase()} ${part.value}`).join(', ');
  return `${suppression.vulnerabilityId} in ${scope}`;
}

function ScopeCell({ suppression }: { suppression: SuppressionDto }) {
  const parts = scopeParts(suppression);
  if (parts.length === 0) return <Badge variant="outline">Everywhere</Badge>;
  return (
    <dl className="grid gap-0.5 text-xs">
      {parts.map((part) => (
        <div key={part.label} className="flex gap-1.5">
          <dt className="shrink-0 text-muted-foreground">{part.label}</dt>
          <dd className="font-mono [overflow-wrap:anywhere]">{part.value}</dd>
        </div>
      ))}
    </dl>
  );
}

const ANY = '';

function CreateSuppressionForm({ onDone }: { onDone: () => void }) {
  const create = useCreateSuppression();
  const [vulnerabilityId, setVulnerabilityId] = useState('');
  const [expiresOn, setExpiresOn] = useState(() => localDay(new Date(Date.now() + 90 * DAY_MS)));
  const [description, setDescription] = useState('');
  const [clusterId, setClusterId] = useState(ANY);
  const [namespace, setNamespace] = useState('');
  const [image, setImage] = useState('');
  const [packageName, setPackageName] = useState('');
  const options = useFilterOptions();
  const imageSuggestions = useImageSuggestions(
    useDeferredValue(image.trim()),
    clusterId || undefined,
  );
  const namespaces = [
    ...new Set(
      (options.data?.namespaces ?? [])
        .filter((n) => n.namespace !== '' && (clusterId === ANY || n.clusterId === clusterId))
        .map((n) => n.namespace),
    ),
  ].sort();
  const everywhere = !clusterId && !namespace.trim() && !image.trim() && !packageName.trim();
  const orNull = (value: string) => (value.trim() === '' ? null : value.trim());
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    create.mutate(
      {
        vulnerabilityId: vulnerabilityId.trim(),
        clusterId: orNull(clusterId),
        namespace: orNull(namespace),
        image: orNull(image),
        packageName: orNull(packageName),
        expiresAt: endOfLocalDay(expiresOn),
        description: orNull(description),
      },
      { onSuccess: onDone },
    );
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>New suppression</CardTitle>
        <CardDescription>
          The vulnerability disappears from every number and list, for everyone, until the end of
          the chosen day: everywhere, or only where you limit it to. Record why in the description:
          it is kept in the audit log.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 md:grid-cols-[minmax(0,16rem)_minmax(0,12rem)_minmax(0,1fr)]"
          onSubmit={submit}
          aria-label="New suppression"
        >
          <Field label="Vulnerability" hint="A CVE, GHSA, or other id from the reports.">
            {(props) => (
              <Input
                {...props}
                required
                maxLength={200}
                placeholder="CVE-2024-1234"
                value={vulnerabilityId}
                onChange={(event) => {
                  setVulnerabilityId(event.target.value);
                }}
              />
            )}
          </Field>
          <ExpiryField value={expiresOn} onChange={setExpiresOn} />
          <Field label="Description (optional)" hint="Up to 500 characters.">
            {(props) => (
              <Input
                {...props}
                maxLength={500}
                placeholder="Not exploitable: the affected function is never called"
                value={description}
                onChange={(event) => {
                  setDescription(event.target.value);
                }}
              />
            )}
          </Field>
          <fieldset className="grid gap-3 rounded-md border p-4 md:col-span-3">
            <legend className="px-1 text-sm font-medium">Limit to (optional)</legend>
            <p className="text-xs text-muted-foreground" data-testid="suppression-reach">
              {everywhere
                ? 'Nothing filled in: the vulnerability is suppressed everywhere, in every cluster.'
                : 'Suppressed only where everything filled in here matches; counted everywhere else.'}
            </p>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Field label="Cluster">
                {(props) => (
                  <select
                    {...props}
                    className={selectClass}
                    value={clusterId}
                    onChange={(event) => {
                      setClusterId(event.target.value);
                    }}
                  >
                    <option value={ANY}>Any cluster</option>
                    {(options.data?.clusters ?? []).map((cluster) => (
                      <option key={cluster.id} value={cluster.id}>
                        {cluster.displayName}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
              <Field label="Namespace">
                {(props) => (
                  <>
                    <Input
                      {...props}
                      maxLength={63}
                      placeholder="Any namespace"
                      autoComplete="off"
                      list="suppression-namespaces"
                      value={namespace}
                      onChange={(event) => {
                        setNamespace(event.target.value);
                      }}
                    />
                    <datalist id="suppression-namespaces">
                      {namespaces.map((name) => (
                        <option key={name} value={name} />
                      ))}
                    </datalist>
                  </>
                )}
              </Field>
              <Field label="Image" hint="Without a tag, every tag of the image.">
                {(props) => (
                  <>
                    <Input
                      {...props}
                      maxLength={500}
                      placeholder="Any image"
                      autoComplete="off"
                      spellCheck={false}
                      list="suppression-images"
                      value={image}
                      onChange={(event) => {
                        setImage(event.target.value);
                      }}
                    />
                    <datalist id="suppression-images">
                      {imageSuggestions.map((name) => (
                        <option key={name} value={name} />
                      ))}
                    </datalist>
                  </>
                )}
              </Field>
              <Field label="Package" hint="The exact name, as in Findings.">
                {(props) => (
                  <Input
                    {...props}
                    maxLength={300}
                    placeholder="Any package"
                    autoComplete="off"
                    spellCheck={false}
                    value={packageName}
                    onChange={(event) => {
                      setPackageName(event.target.value);
                    }}
                  />
                )}
              </Field>
            </div>
          </fieldset>
          <div className="grid gap-3 md:col-span-3">
            <FormError message={create.error ? errorMessage(create.error) : null} />
            <div className="flex gap-2">
              <Button type="submit" disabled={create.isPending}>
                Suppress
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

function EditSuppressionRow({
  suppression,
  onDone,
}: {
  suppression: SuppressionDto;
  onDone: () => void;
}) {
  const update = useUpdateSuppression();
  const [expiresOn, setExpiresOn] = useState(() =>
    suppression.active ? localDay(new Date(suppression.expiresAt)) : '',
  );
  const [description, setDescription] = useState(suppression.description ?? '');
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    update.mutate(
      {
        id: suppression.id,
        expiresAt: endOfLocalDay(expiresOn),
        description: description.trim() === '' ? null : description.trim(),
      },
      { onSuccess: onDone },
    );
  };
  return (
    <tr className="border-b bg-muted/30">
      <td colSpan={6} className="px-3 py-3">
        <form
          onSubmit={submit}
          aria-label={`Edit suppression of ${nameOf(suppression)}`}
          className="grid gap-3 md:grid-cols-[minmax(0,12rem)_minmax(0,1fr)]"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 md:col-span-2">
            <span className="font-mono text-sm font-medium">{suppression.vulnerabilityId}</span>
            <ScopeCell suppression={suppression} />
          </div>
          <ExpiryField value={expiresOn} onChange={setExpiresOn} />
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
          <div className="grid gap-3 md:col-span-2">
            <FormError message={update.error ? errorMessage(update.error) : null} />
            <div className="flex gap-2">
              <Button type="submit" size="sm" disabled={update.isPending}>
                Save
              </Button>
              <Button type="button" size="sm" variant="outline" onClick={onDone}>
                Cancel
              </Button>
            </div>
          </div>
        </form>
      </td>
    </tr>
  );
}

function SuppressionRow({
  suppression,
  onEdit,
}: {
  suppression: SuppressionDto;
  onEdit: () => void;
}) {
  const remove = useDeleteSuppression();
  return (
    <tr className={rowClass}>
      <Td>
        {suppression.active && scopeParts(suppression).length === 0 ? (
          <span className="font-mono text-sm font-medium">{suppression.vulnerabilityId}</span>
        ) : (
          // Expired or limited to a scope: the details page shows where it still counts.
          <Link
            to={`/vulnerabilities/${encodeURIComponent(suppression.vulnerabilityId)}`}
            className="font-mono text-sm font-medium underline-offset-4 hover:underline"
          >
            {suppression.vulnerabilityId}
          </Link>
        )}
      </Td>
      <Td className="max-w-sm min-w-64 whitespace-normal">
        <ScopeCell suppression={suppression} />
      </Td>
      <Td>
        {suppression.active ? (
          <Badge variant="outline">Active</Badge>
        ) : (
          <Badge variant="outline" className="text-muted-foreground">
            Expired
          </Badge>
        )}
      </Td>
      <Td>
        <div className="whitespace-nowrap">{formatDateTime(suppression.expiresAt)}</div>
        <div className="text-xs text-muted-foreground">{formatRelative(suppression.expiresAt)}</div>
      </Td>
      <Td>
        {suppression.description ? (
          <div className="max-w-md xl:max-w-2xl">{suppression.description}</div>
        ) : (
          <span className="text-muted-foreground">No description</span>
        )}
        <div className="text-xs text-muted-foreground">
          By {suppression.createdBy ?? 'unknown'}, {formatRelative(suppression.createdAt)}
        </div>
      </Td>
      <Td className="text-right">
        <span className="inline-flex gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={onEdit}
            aria-label={`Edit ${nameOf(suppression)}`}
          >
            <Pencil aria-hidden />
            {suppression.active ? 'Edit' : 'Renew'}
          </Button>
          <ConfirmButton
            confirmLabel={`Delete ${nameOf(suppression)}`}
            disabled={remove.isPending}
            onConfirm={() => {
              remove.mutate(suppression.id);
            }}
          >
            Delete
          </ConfirmButton>
        </span>
      </Td>
    </tr>
  );
}

function VulnerabilitySuppressions() {
  const [status, setStatus] = useState<(typeof SUPPRESSION_STATUSES)[number]>('all');
  const [search, setSearch] = useState('');
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const suppressions = useSuppressions({ status, q: search.trim() || undefined });

  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <p className="max-w-3xl text-sm text-muted-foreground">
          Accepted or not applicable vulnerabilities, left out of every number, list, chart, and
          export until their expiry date, everywhere or only in one cluster, namespace, image, or
          package. Expired suppressions stay listed for the record and can be renewed.
        </p>
        <Button
          aria-expanded={creating}
          onClick={() => {
            setCreating((value) => !value);
          }}
        >
          <Plus aria-hidden />
          New suppression
        </Button>
      </div>
      {creating && (
        <CreateSuppressionForm
          onDone={() => {
            setCreating(false);
          }}
        />
      )}
      <div className="flex flex-wrap items-center gap-3">
        <form
          role="search"
          className="relative w-full max-w-sm"
          onSubmit={(event) => {
            event.preventDefault();
          }}
        >
          <Search className="absolute top-2.5 left-2.5 size-4 text-muted-foreground" aria-hidden />
          <Input
            aria-label="Search suppressions"
            placeholder="Search by id, scope, or description"
            className="pl-8"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value);
            }}
          />
        </form>
        <div role="group" aria-label="Status" className="inline-flex rounded-md border p-0.5">
          {SUPPRESSION_STATUSES.map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={status === value}
              onClick={() => {
                setStatus(value);
              }}
              className={
                status === value
                  ? 'rounded px-3 py-1 text-sm font-medium bg-accent'
                  : 'rounded px-3 py-1 text-sm text-muted-foreground hover:text-foreground'
              }
            >
              {STATUS_LABEL[value]}
            </button>
          ))}
        </div>
      </div>
      <QueryState query={suppressions} label="suppressions">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>
              {status === 'all' && !search
                ? 'No suppressions. Every vulnerability of the counted severities is shown.'
                : 'No suppressions match.'}
            </EmptyState>
          ) : (
            <DataTable>
              <thead className={theadClass}>
                <tr>
                  <Th>Vulnerability</Th>
                  <Th>Applies to</Th>
                  <Th>Status</Th>
                  <Th>Valid until</Th>
                  <Th>Description</Th>
                  <Th className="text-right">
                    <span className="sr-only">Actions</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((suppression) =>
                  editing === suppression.id ? (
                    <EditSuppressionRow
                      key={suppression.id}
                      suppression={suppression}
                      onDone={() => {
                        setEditing(null);
                      }}
                    />
                  ) : (
                    <SuppressionRow
                      key={suppression.id}
                      suppression={suppression}
                      onEdit={() => {
                        setEditing(suppression.id);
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

const TABS = [
  { value: 'vulnerabilities', label: 'Vulnerabilities' },
  { value: 'namespaces', label: 'Namespaces' },
] as const;

/** Suppressed vulnerabilities and excluded namespaces, one tab each (tab in the URL). */
export function SettingsSuppressionsPage() {
  const [search, setSearch] = useSearchParams();
  const tab = search.get('tab') === 'namespaces' ? 'namespaces' : 'vulnerabilities';
  return (
    <div className="grid gap-6">
      <div className="grid gap-4">
        <h1 className="text-2xl font-semibold tracking-tight">Suppressions</h1>
        <div role="tablist" aria-label="Suppressions" className="flex gap-1 border-b">
          {TABS.map((item) => (
            <button
              key={item.value}
              type="button"
              role="tab"
              id={`suppressions-tab-${item.value}`}
              aria-selected={tab === item.value}
              aria-controls={`suppressions-panel-${item.value}`}
              onClick={() => {
                setSearch(item.value === 'vulnerabilities' ? {} : { tab: item.value }, {
                  replace: true,
                });
              }}
              className={
                tab === item.value
                  ? '-mb-px border-b-2 border-primary px-3 py-2 text-sm font-medium'
                  : '-mb-px border-b-2 border-transparent px-3 py-2 text-sm text-muted-foreground hover:text-foreground'
              }
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>
      <div
        role="tabpanel"
        id={`suppressions-panel-${tab}`}
        aria-labelledby={`suppressions-tab-${tab}`}
      >
        {tab === 'namespaces' ? <NamespaceExclusions /> : <VulnerabilitySuppressions />}
      </div>
    </div>
  );
}
