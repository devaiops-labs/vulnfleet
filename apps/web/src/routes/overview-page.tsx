import { Link } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityBar, SeverityCells, SeverityHeaderCells } from '@/components/dashboard/severity';
import { StatTile } from '@/components/dashboard/stat-tile';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useBranding } from '@/features/branding/branding';
import { useOverview } from '@/features/dashboard/queries';
import { TopImages, TopNamespaces } from '@/features/dashboard/rankings';
import { SeverityTrend } from '@/features/dashboard/severity-trend';
import { SyncStatus } from '@/features/dashboard/sync-status';
import { SystemStatusCard } from '@/features/system/system-status-card';
import { formatNumber } from '@/lib/format';

export function OverviewPage() {
  const query = useOverview();
  const branding = useBranding();
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Fleet overview</h1>
        {branding.tagline && <p className="text-muted-foreground">{branding.tagline}</p>}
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
                  label="Critical occurrences"
                  value={overview.totals.bySeverity.CRITICAL}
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
                  <SeverityTrend />
                </CardContent>
              </Card>
              <div className="grid gap-6 lg:grid-cols-2">
                <TopNamespaces namespaces={overview.topNamespaces} />
                <TopImages />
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
