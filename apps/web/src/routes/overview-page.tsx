import { Link, useSearchParams } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityBar, SeverityCells, SeverityHeaderCells } from '@/components/dashboard/severity';
import { StatTile } from '@/components/dashboard/stat-tile';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useBranding } from '@/features/branding/branding';
import { useFilterOptions, useOverview } from '@/features/dashboard/queries';
import { TopImages, TopNamespaces } from '@/features/dashboard/rankings';
import { SeverityTrend } from '@/features/dashboard/severity-trend';
import { SyncStatus } from '@/features/dashboard/sync-status';
import { SystemStatusCard } from '@/features/system/system-status-card';
import { useCurrentUser } from '@/features/auth/queries';
import { useCountedSeverities, useVulnerabilitySettings } from '@/features/settings/queries';
import { formatNumber } from '@/lib/format';
import { SEVERITY_LABEL } from '@/lib/severity';

/** What the numbers include: counted severities and suppressions (docs/adr/0015). */
function CountingNote() {
  const settings = useVulnerabilitySettings();
  const me = useCurrentUser();
  if (!settings.data) return null;
  const { severities, activeSuppressions } = settings.data;
  const labels = severities.map((severity) => SEVERITY_LABEL[severity]);
  const list =
    labels.length <= 1
      ? labels.join('')
      : `${labels.slice(0, -1).join(', ')} and ${labels.at(-1) ?? ''}`;
  return (
    <p className="text-xs text-muted-foreground" data-testid="counting-note">
      Counting {severities.length === 5 ? 'every severity' : `${list} vulnerabilities`}
      {activeSuppressions > 0 &&
        `, without ${formatNumber(activeSuppressions)} suppressed ${activeSuppressions === 1 ? 'vulnerability' : 'vulnerabilities'}`}
      .{' '}
      {me.data?.isPlatformAdmin && (
        <Link to="/system/settings/severities" className="underline underline-offset-2">
          Change
        </Link>
      )}
    </p>
  );
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** All clusters in scope, or one. The choice lives in the URL (?clusterId=). */
function ClusterPicker({
  value,
  onChange,
}: {
  value: string | undefined;
  onChange: (clusterId: string | undefined) => void;
}) {
  const options = useFilterOptions();
  const clusters = options.data?.clusters ?? [];
  if (clusters.length < 2 && !value) return null;
  return (
    <div className="grid gap-1.5">
      <label htmlFor="overview-cluster" className="text-sm font-medium">
        Cluster
      </label>
      <select
        id="overview-cluster"
        className="h-9 min-w-56 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring"
        value={value ?? ''}
        onChange={(e) => {
          onChange(e.target.value || undefined);
        }}
      >
        <option value="">All clusters</option>
        {clusters.map((cluster) => (
          <option key={cluster.id} value={cluster.id}>
            {cluster.displayName} ({cluster.name})
          </option>
        ))}
      </select>
    </div>
  );
}

export function OverviewPage() {
  const [search, setSearch] = useSearchParams();
  const raw = search.get('clusterId') ?? undefined;
  const clusterId = raw && UUID.test(raw) ? raw : undefined;
  const query = useOverview(clusterId);
  const options = useFilterOptions();
  const selected = options.data?.clusters.find((cluster) => cluster.id === clusterId);
  const branding = useBranding();
  // The most severe counted severity (Critical unless an admin left it out).
  const topSeverity = useCountedSeverities()[0] ?? 'CRITICAL';
  const pickCluster = (id: string | undefined) => {
    setSearch(
      (current) => {
        const next = new URLSearchParams(current);
        if (id) next.set('clusterId', id);
        else next.delete('clusterId');
        return next;
      },
      { replace: true },
    );
  };
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            {clusterId ? `${selected?.displayName ?? 'Cluster'} overview` : 'Fleet overview'}
          </h1>
          {branding.tagline && <p className="text-muted-foreground">{branding.tagline}</p>}
          <CountingNote />
        </div>
        <ClusterPicker value={clusterId} onChange={pickCluster} />
      </div>
      <QueryState query={query} label="the overview">
        {(overview) =>
          overview.clusters.length === 0 ? (
            <Card>
              <CardContent className="pt-6">
                <EmptyState>
                  No clusters in your scope yet. Platform admins register clusters through the admin
                  API; other users see data once they are granted access.
                </EmptyState>
              </CardContent>
            </Card>
          ) : (
            <>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <StatTile
                  label="Occurrences"
                  value={overview.totals.occurrences}
                  hint={`${formatNumber(overview.reports)} reports, ${formatNumber(overview.images)} images`}
                />
                <StatTile
                  label="Unique vulnerabilities"
                  value={overview.totals.uniqueVulnerabilities}
                />
                <StatTile
                  label={`${SEVERITY_LABEL[topSeverity]} occurrences`}
                  value={overview.totals.bySeverity[topSeverity]}
                />
                <StatTile
                  label="Fix available"
                  value={overview.totals.fixable}
                  hint="Occurrences with a fixed version"
                />
              </div>
              <Card>
                <CardHeader>
                  <CardTitle>Occurrences by severity</CardTitle>
                </CardHeader>
                <CardContent>
                  <SeverityBar counts={overview.totals.bySeverity} />
                </CardContent>
              </Card>
              <Card>
                <CardHeader>
                  <CardTitle>Trends</CardTitle>
                </CardHeader>
                <CardContent>
                  <SeverityTrend {...(clusterId ? { clusterId } : {})} />
                </CardContent>
              </Card>
              <div className="grid gap-6 lg:grid-cols-2">
                <TopNamespaces namespaces={overview.topNamespaces} />
                <TopImages {...(clusterId ? { clusterId } : {})} />
              </div>
              <section className="flex flex-col gap-3" aria-labelledby="clusters-heading">
                <h2 id="clusters-heading" className="text-lg font-semibold">
                  Clusters
                </h2>
                <DataTable>
                  <thead className={theadClass}>
                    <tr>
                      <Th>Cluster</Th>
                      <Th>Data</Th>
                      <Th className="text-right">Namespaces</Th>
                      <SeverityHeaderCells />
                      <Th className="text-right">Unique</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.clusters.map((cluster) => (
                      <tr key={cluster.id} className={rowClass}>
                        <Td>
                          <Link
                            to={`/clusters/${cluster.id}`}
                            className="font-medium hover:underline"
                          >
                            {cluster.displayName}
                          </Link>
                          <div className="text-xs text-muted-foreground">{cluster.name}</div>
                        </Td>
                        <Td>
                          <SyncStatus cluster={cluster} />
                        </Td>
                        <Td className="text-right tabular-nums">
                          {formatNumber(cluster.namespaces)}
                        </Td>
                        <SeverityCells counts={cluster.totals.bySeverity} />
                        <Td className="text-right tabular-nums">
                          {formatNumber(cluster.totals.uniqueVulnerabilities)}
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </DataTable>
              </section>
            </>
          )
        }
      </QueryState>
      <div className="md:w-1/2">
        <SystemStatusCard />
      </div>
    </div>
  );
}
