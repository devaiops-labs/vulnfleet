import { ArrowLeft, PlugZap, RefreshCw } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import type { z } from 'zod';
import type { clusterSchema } from '@vulnfleet/shared';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import { errorMessage } from '@/lib/api';
import { formatDateTime, formatRelative } from '@/lib/format';
import {
  useAdminCluster,
  useConnectionTest,
  useDeleteCluster,
  useReplaceToken,
  useRequestSync,
  useSyncRuns,
  useTestConnection,
  useUpdateCluster,
} from '@/features/admin/queries';
import { SyncStatusBadge } from '@/features/admin/sync-status-badge';
import { textareaClass } from './admin-clusters-page';

type Cluster = z.infer<typeof clusterSchema>;

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm">{children}</dd>
    </div>
  );
}

function Actions({ cluster }: { cluster: Cluster }) {
  const sync = useRequestSync();
  const test = useTestConnection();
  const [testId, setTestId] = useState<string | null>(null);
  const result = useConnectionTest(cluster.id, testId);
  const done = result.data && ['SUCCEEDED', 'FAILED'].includes(result.data.status);

  return (
    <Card>
      <CardHeader>
        <CardTitle>Connection</CardTitle>
        <CardDescription>
          The collector runs both actions within a few seconds; this page refreshes on its own.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            disabled={test.isPending || (testId !== null && !done)}
            onClick={() => {
              test.mutate(cluster.id, {
                onSuccess: (created) => {
                  setTestId(created.id);
                },
              });
            }}
          >
            <PlugZap aria-hidden />
            Test connection
          </Button>
          <Button
            variant="outline"
            disabled={sync.isPending || !cluster.enabled}
            onClick={() => {
              sync.mutate(cluster.id);
            }}
          >
            <RefreshCw aria-hidden />
            Sync now
          </Button>
        </div>
        {sync.isSuccess && (
          <p role="status" className="text-sm">
            Sync requested.
          </p>
        )}
        <FormError
          message={
            test.error ? errorMessage(test.error) : sync.error ? errorMessage(sync.error) : null
          }
        />
        {result.data && (
          <div role="status" className="grid gap-2 rounded-md border p-3 text-sm">
            <p className="font-medium">
              Connection test:{' '}
              {result.data.status === 'SUCCEEDED'
                ? 'succeeded'
                : result.data.status === 'FAILED'
                  ? 'failed'
                  : 'running…'}
            </p>
            {result.data.message && <p className="text-muted-foreground">{result.data.message}</p>}
            <ul className="grid gap-1">
              {result.data.checks.map((check) => (
                <li key={check.name}>
                  {check.ok ? 'OK' : 'Failed'}: {check.name}. {check.message}
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function Settings({ cluster }: { cluster: Cluster }) {
  const update = useUpdateCluster();
  const [form, setForm] = useState({
    displayName: cluster.displayName,
    apiUrl: cluster.apiUrl,
    caCertPem: cluster.caCertPem,
    syncMinutes: String(Math.round(cluster.syncIntervalSeconds / 60)),
    enabled: cluster.enabled,
  });
  const set = (patch: Partial<typeof form>) => {
    setForm((current) => ({ ...current, ...patch }));
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    update.mutate({
      id: cluster.id,
      input: {
        displayName: form.displayName,
        apiUrl: form.apiUrl,
        caCertPem: form.caCertPem,
        syncIntervalSeconds: Number(form.syncMinutes) * 60,
        enabled: form.enabled,
      },
    });
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Settings</CardTitle>
      </CardHeader>
      <CardContent>
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={submit} aria-label="Cluster settings">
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
          <Field label="API server URL">
            {(props) => (
              <Input
                {...props}
                type="url"
                required
                value={form.apiUrl}
                onChange={(e) => {
                  set({ apiUrl: e.target.value });
                }}
              />
            )}
          </Field>
          <Field label="Sync every (minutes)">
            {(props) => (
              <Input
                {...props}
                type="number"
                min={1}
                max={1440}
                required
                value={form.syncMinutes}
                onChange={(e) => {
                  set({ syncMinutes: e.target.value });
                }}
              />
            )}
          </Field>
          <label className="flex items-center gap-2 self-end pb-2 text-sm">
            <input
              type="checkbox"
              className="size-4"
              checked={form.enabled}
              onChange={(e) => {
                set({ enabled: e.target.checked });
              }}
            />
            Collect from this cluster
          </label>
          <div className="sm:col-span-2">
            <Field
              label="CA certificate (PEM)"
              hint="Required. The certificate authority that signed the API server certificate, usually the cluster's own CA (the ca.crt of the ServiceAccount token Secret; see deploy/cluster-rbac). Vulnfleet trusts only this CA for the cluster."
            >
              {(props) => (
                <textarea
                  {...props}
                  className={textareaClass}
                  required
                  spellCheck={false}
                  value={form.caCertPem}
                  onChange={(e) => {
                    set({ caCertPem: e.target.value });
                  }}
                />
              )}
            </Field>
          </div>
          <div className="grid gap-3 sm:col-span-2">
            <FormError message={update.error ? errorMessage(update.error) : null} />
            {update.isSuccess && (
              <p role="status" className="text-sm">
                Saved.
              </p>
            )}
            <div>
              <Button type="submit" variant="outline" disabled={update.isPending}>
                Save
              </Button>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function Token({ cluster }: { cluster: Cluster }) {
  const replace = useReplaceToken();
  const [token, setToken] = useState('');
  return (
    <Card>
      <CardHeader>
        <CardTitle>ServiceAccount token</CardTitle>
        <CardDescription>
          Write-only. Last replaced {formatRelative(cluster.tokenUpdatedAt)}.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3"
          aria-label="Replace token"
          onSubmit={(event) => {
            event.preventDefault();
            replace.mutate(
              { id: cluster.id, token },
              {
                onSuccess: () => {
                  setToken('');
                },
              },
            );
          }}
        >
          <Field label="New token">
            {(props) => (
              <Input
                {...props}
                type="password"
                autoComplete="off"
                required
                value={token}
                onChange={(e) => {
                  setToken(e.target.value);
                }}
              />
            )}
          </Field>
          <FormError message={replace.error ? errorMessage(replace.error) : null} />
          {replace.isSuccess && (
            <p role="status" className="text-sm">
              Token replaced.
            </p>
          )}
          <div>
            <Button type="submit" variant="outline" disabled={replace.isPending}>
              Replace token
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function SyncRuns({ clusterId }: { clusterId: string }) {
  const runs = useSyncRuns(clusterId);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Recent syncs</CardTitle>
      </CardHeader>
      <CardContent>
        <QueryState query={runs} label="sync runs">
          {(data) =>
            data.items.length === 0 ? (
              <EmptyState>No sync yet.</EmptyState>
            ) : (
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <Th>Started</Th>
                    <Th>Trigger</Th>
                    <Th>Result</Th>
                    <Th className="text-right">Reports</Th>
                    <Th>Error</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((run) => (
                    <tr key={run.id} className={rowClass}>
                      <Td title={formatDateTime(run.startedAt)}>{formatRelative(run.startedAt)}</Td>
                      <Td>{run.trigger}</Td>
                      <Td>
                        <SyncStatusBadge status={run.status} />
                      </Td>
                      <Td className="text-right tabular-nums">{run.reportsSeen}</Td>
                      <Td className="min-w-64 text-xs break-words whitespace-normal text-muted-foreground">
                        {run.errorMessage ?? ''}
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </DataTable>
            )
          }
        </QueryState>
      </CardContent>
    </Card>
  );
}

export function AdminClusterPage() {
  const { id = '' } = useParams();
  const cluster = useAdminCluster(id);
  const remove = useDeleteCluster();
  const navigate = useNavigate();
  return (
    <div className="grid gap-6">
      <Link
        to="/system/clusters"
        className="inline-flex items-center gap-1 justify-self-start text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft className="size-4" aria-hidden />
        Clusters
      </Link>
      <QueryState query={cluster} label="the cluster">
        {(data) => (
          <>
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <h1 className="text-2xl font-semibold tracking-tight">{data.displayName}</h1>
                <p className="font-mono text-xs text-muted-foreground">{data.name}</p>
              </div>
              {!data.enabled && <Badge variant="outline">Disabled</Badge>}
            </div>
            <dl className="grid grid-cols-2 gap-4 rounded-lg border p-4 sm:grid-cols-4">
              <Fact label="Last sync">
                <SyncStatusBadge status={data.lastSyncStatus} />
              </Fact>
              <Fact label="Last success">
                {data.lastSuccessfulSyncAt ? formatRelative(data.lastSuccessfulSyncAt) : 'Never'}
              </Fact>
              <Fact label="Reports / findings">
                {data.reportCount} / {data.findingCount}
              </Fact>
              <Fact label="CA expires">{formatDateTime(data.caCertNotAfter)}</Fact>
              <Fact label="CA fingerprint (SHA-256)">
                <span className="break-all font-mono text-xs">{data.caCertFingerprintSha256}</span>
              </Fact>
            </dl>
            {data.lastSyncError && (
              <p
                role="alert"
                className="rounded-md border border-destructive/40 p-3 text-sm text-destructive"
              >
                Last error: {data.lastSyncError}
              </p>
            )}
            <Actions cluster={data} />
            <SyncRuns clusterId={data.id} />
            <Settings key={data.updatedAt} cluster={data} />
            <Token cluster={data} />
            <Card>
              <CardHeader>
                <CardTitle>Delete</CardTitle>
                <CardDescription>
                  Deletes the cluster with its reports, history and grants. The audit log keeps its
                  records. Nothing is changed in the cluster itself.
                </CardDescription>
              </CardHeader>
              <CardContent className="grid gap-2">
                <FormError message={remove.error ? errorMessage(remove.error) : null} />
                <div>
                  <ConfirmButton
                    confirmLabel={`Delete ${data.name} and its data`}
                    disabled={remove.isPending}
                    onConfirm={() => {
                      remove.mutate(data.id, {
                        onSuccess: () => void navigate('/system/clusters', { replace: true }),
                      });
                    }}
                  >
                    Delete cluster
                  </ConfirmButton>
                </div>
              </CardContent>
            </Card>
          </>
        )}
      </QueryState>
    </div>
  );
}
