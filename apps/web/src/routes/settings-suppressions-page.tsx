import { Pencil, Plus, Search } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { SUPPRESSION_MAX_DAYS, SUPPRESSION_STATUSES, type SuppressionDto } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import { NamespaceExclusions } from '@/features/settings/namespace-exclusions';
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

function CreateSuppressionForm({ onDone }: { onDone: () => void }) {
  const create = useCreateSuppression();
  const [vulnerabilityId, setVulnerabilityId] = useState('');
  const [expiresOn, setExpiresOn] = useState(() => localDay(new Date(Date.now() + 90 * DAY_MS)));
  const [description, setDescription] = useState('');
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    create.mutate(
      {
        vulnerabilityId: vulnerabilityId.trim(),
        expiresAt: endOfLocalDay(expiresOn),
        description: description.trim() === '' ? null : description.trim(),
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
          the chosen day. Record why in the description: it is kept in the audit log.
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
      <td colSpan={5} className="px-3 py-3">
        <form
          onSubmit={submit}
          aria-label={`Edit suppression of ${suppression.vulnerabilityId}`}
          className="grid gap-3 md:grid-cols-[minmax(0,12rem)_minmax(0,1fr)]"
        >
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
        {suppression.active ? (
          <span className="font-mono text-sm font-medium">{suppression.vulnerabilityId}</span>
        ) : (
          // Expired: counted again, so the details page exists when it affects something.
          <Link
            to={`/vulnerabilities/${encodeURIComponent(suppression.vulnerabilityId)}`}
            className="font-mono text-sm font-medium underline-offset-4 hover:underline"
          >
            {suppression.vulnerabilityId}
          </Link>
        )}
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
            aria-label={`Edit ${suppression.vulnerabilityId}`}
          >
            <Pencil aria-hidden />
            {suppression.active ? 'Edit' : 'Renew'}
          </Button>
          <ConfirmButton
            confirmLabel={`Delete ${suppression.vulnerabilityId}`}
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
          export until their expiry date. Expired suppressions stay listed for the record and can be
          renewed.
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
            placeholder="Search by id or description"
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
