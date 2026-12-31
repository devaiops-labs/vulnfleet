import { Info, Plus, SquareTerminal } from 'lucide-react';
import { useId, useState, type SyntheticEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { DataTable, Pagination, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Field, FormError, Input } from '@/components/ui/input';
import { errorMessage } from '@/lib/api';
import { formatRelative } from '@/lib/format';
import { ClusterSetupCommands } from '@/features/admin/cluster-setup-commands';
import { SyncStatusBadge } from '@/features/admin/sync-status-badge';
import { useAdminClusters, useCreateCluster } from '@/features/admin/queries';

export const textareaClass =
  'min-h-24 w-full rounded-md border bg-background px-3 py-2 font-mono text-xs outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50';

function RegisterClusterForm() {
  const create = useCreateCluster();
  const navigate = useNavigate();
  const [showCommands, setShowCommands] = useState(false);
  const commandsId = useId();
  const [form, setForm] = useState({
    name: '',
    displayName: '',
    apiUrl: 'https://',
    caCertPem: '',
    token: '',
    syncMinutes: '15',
  });
  const set = (patch: Partial<typeof form>) => {
    setForm((current) => ({ ...current, ...patch }));
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    create.mutate(
      {
        name: form.name,
        displayName: form.displayName,
        apiUrl: form.apiUrl,
        caCertPem: form.caCertPem,
        token: form.token,
        syncIntervalSeconds: Number(form.syncMinutes) * 60,
        enabled: true,
      },
      {
        onSuccess: (cluster) => {
          set({ token: '' });
          void navigate(`/system/clusters/${cluster.id}`);
        },
      },
    );
  };
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="grid gap-1.5">
            <CardTitle>Register a cluster</CardTitle>
            <CardDescription>
              Give Vulnfleet read-only access to the cluster first: the setup commands create the
              ServiceAccount and print the API server URL, CA certificate and token asked for here.
              The token is encrypted and never shown again.
            </CardDescription>
          </div>
          <Button
            variant="outline"
            aria-expanded={showCommands}
            aria-controls={commandsId}
            onClick={() => {
              setShowCommands((value) => !value);
            }}
          >
            <SquareTerminal aria-hidden />
            {showCommands ? 'Hide setup commands' : 'Show setup commands'}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="grid min-w-0 gap-4">
        <div
          role="note"
          aria-label="Before you start"
          className="flex items-start gap-3 rounded-md border border-series-1/40 bg-series-1/5 p-3 text-sm"
        >
          <Info className="mt-0.5 size-4 shrink-0 text-series-1" aria-hidden />
          <div className="grid gap-0.5">
            <p className="font-medium">
              The Trivy Operator must already be running in the cluster.
            </p>
            <p className="text-muted-foreground">
              Vulnfleet only reads the reports it creates; it never scans or installs anything. Not
              there yet? Follow{' '}
              <Link
                to="/trivy-operator/install"
                className="font-medium text-foreground underline underline-offset-4"
              >
                Trivy Operator &gt; Installation
              </Link>{' '}
              first, then come back.
            </p>
          </div>
        </div>
        {showCommands && <ClusterSetupCommands id={commandsId} />}
        <form
          className="grid gap-3 sm:grid-cols-2"
          onSubmit={submit}
          aria-label="Register a cluster"
        >
          <Field label="Name" hint="Lowercase letters, digits and hyphens; used in URLs.">
            {(props) => (
              <Input
                {...props}
                required
                value={form.name}
                onChange={(e) => {
                  set({ name: e.target.value });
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
          <div className="sm:col-span-2">
            <Field
              label="CA certificate (PEM)"
              hint="Required. The certificate authority that signed the API server certificate, usually the cluster's own CA (the ca.crt of the ServiceAccount token Secret, printed by the setup commands). Vulnfleet trusts only this CA for the cluster."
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
          <div className="sm:col-span-2">
            <Field label="ServiceAccount token" hint="Write-only.">
              {(props) => (
                <Input
                  {...props}
                  type="password"
                  autoComplete="off"
                  required
                  value={form.token}
                  onChange={(e) => {
                    set({ token: e.target.value });
                  }}
                />
              )}
            </Field>
          </div>
          <div className="grid gap-3 sm:col-span-2">
            <FormError message={create.error ? errorMessage(create.error) : null} />
            <div>
              <Button type="submit" disabled={create.isPending}>
                Register cluster
              </Button>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

export function AdminClustersPage() {
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const clusters = useAdminClusters({ page });
  return (
    <div className="grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Clusters</h1>
          <p className="text-sm text-muted-foreground">
            Registered clusters, how they connect, and how their last sync went.
          </p>
        </div>
        <Button
          aria-expanded={creating}
          onClick={() => {
            setCreating((value) => !value);
          }}
        >
          <Plus aria-hidden />
          Register cluster
        </Button>
      </div>
      {creating && <RegisterClusterForm />}
      <QueryState query={clusters} label="clusters">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No clusters registered yet.</EmptyState>
          ) : (
            <div className="grid gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <Th>Cluster</Th>
                    <Th>State</Th>
                    <Th>Last sync</Th>
                    <Th>Last success</Th>
                    <Th className="text-right">Reports</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((cluster) => (
                    <tr key={cluster.id} className={rowClass}>
                      <Td>
                        <Link
                          to={`/system/clusters/${cluster.id}`}
                          className="font-medium underline-offset-4 hover:underline"
                        >
                          {cluster.displayName}
                        </Link>
                        <div className="text-xs text-muted-foreground">{cluster.name}</div>
                      </Td>
                      <Td>
                        {cluster.enabled ? (
                          cluster.stale ? (
                            <Badge variant="destructive">Stale</Badge>
                          ) : (
                            <Badge variant="success">Fresh</Badge>
                          )
                        ) : (
                          <Badge variant="outline">Disabled</Badge>
                        )}
                      </Td>
                      <Td>
                        <SyncStatusBadge status={cluster.lastSyncStatus} />
                      </Td>
                      <Td>
                        {cluster.lastSuccessfulSyncAt
                          ? formatRelative(cluster.lastSuccessfulSyncAt)
                          : 'Never'}
                      </Td>
                      <Td className="text-right tabular-nums">{cluster.reportCount}</Td>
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
