import { useState } from 'react';
import type { AuditEventDto } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, Pagination, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Field, Input } from '@/components/ui/input';
import { formatDateTime } from '@/lib/format';
import { useAuditEvents } from '@/features/admin/queries';

const ACTIONS = [
  { value: '', label: 'All actions' },
  { value: 'user.', label: 'Users and sign-in' },
  { value: 'user.login_failed', label: 'Failed sign-ins' },
  { value: 'group.', label: 'Groups and members' },
  { value: 'grant.', label: 'Grants' },
  { value: 'cluster.', label: 'Clusters' },
  { value: 'findings.exported', label: 'Exports' },
  { value: 'branding.', label: 'Branding' },
  { value: 'settings.', label: 'Severity levels' },
  { value: 'suppression.', label: 'Suppressions' },
  { value: 'api_token.', label: 'API tokens' },
  { value: 'report.', label: 'Reports (email and PDF)' },
  { value: 'sbom.', label: 'SBOM exports and downloads' },
  { value: 'secrets.', label: 'Exposed secret exports' },
  { value: 'config_audit.', label: 'Config audit exports' },
];

/** Details as "key: value" text. Values are rendered as text, never as HTML. */
function Details({ details }: { details: AuditEventDto['details'] }) {
  if (!details) return null;
  return (
    <dl className="grid gap-0.5 text-xs">
      {Object.entries(details).map(([key, value]) => (
        <div key={key} className="flex gap-1">
          <dt className="text-muted-foreground">{key}:</dt>
          <dd className="break-all">{typeof value === 'string' ? value : JSON.stringify(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

export function AdminAuditPage() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState('');
  const [actor, setActor] = useState('');
  const events = useAuditEvents({ page, action, actor: actor.trim() });

  return (
    <div className="grid gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Audit log</h1>
        <p className="text-sm text-muted-foreground">
          Sign-ins, changes to clusters, users, groups and grants, and exports. Newest first. Never
          contains passwords or tokens.
        </p>
      </div>
      <form
        className="grid max-w-2xl gap-3 sm:grid-cols-2"
        aria-label="Filter audit events"
        onSubmit={(event) => {
          event.preventDefault();
        }}
      >
        <Field label="Action">
          {(props) => (
            <select
              {...props}
              className="h-9 w-full rounded-md border bg-background px-3 text-sm"
              value={action}
              onChange={(e) => {
                setAction(e.target.value);
                setPage(1);
              }}
            >
              {ACTIONS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Actor">
          {(props) => (
            <Input
              {...props}
              placeholder="Username"
              value={actor}
              onChange={(e) => {
                setActor(e.target.value);
                setPage(1);
              }}
            />
          )}
        </Field>
      </form>
      <QueryState query={events} label="audit events">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No matching events.</EmptyState>
          ) : (
            <div className="grid gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <Th>When</Th>
                    <Th>Actor</Th>
                    <Th>Action</Th>
                    <Th>Details</Th>
                    <Th>Address</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((event) => (
                    <tr key={event.id} className={rowClass}>
                      <Td className="whitespace-nowrap">{formatDateTime(event.occurredAt)}</Td>
                      <Td>{event.actorLabel}</Td>
                      <Td className="font-mono text-xs">{event.action}</Td>
                      <Td className="min-w-64 whitespace-normal">
                        <Details details={event.details} />
                      </Td>
                      <Td className="text-xs text-muted-foreground">{event.ipAddress ?? ''}</Td>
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
