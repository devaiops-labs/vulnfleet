import { Download } from 'lucide-react';
import { Link, useParams } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityBar, SeverityCells, SeverityHeaderCells } from '@/components/dashboard/severity';
import { StatTile } from '@/components/dashboard/stat-tile';
import { DataTable, rowClass, Td, Th, theadClass } from '@/components/dashboard/table';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useClusterDashboard } from '@/features/dashboard/queries';
import { SeverityTrend } from '@/features/dashboard/severity-trend';
import { SyncStatus } from '@/features/dashboard/sync-status';
import { toQueryString } from '@/lib/api';
import { useCountedSeverities } from '@/features/settings/queries';
import { formatNumber, namespaceLabel } from '@/lib/format';
import { SEVERITY_LABEL } from '@/lib/severity';

export function ClusterPage() {
  const { id = '' } = useParams();
  const query = useClusterDashboard(id);
  const topSeverity = useCountedSeverities()[0] ?? 'CRITICAL';
  return (
    <QueryState query={query} label="the cluster">
      {({ cluster, namespaces }) => (
        <div className="flex flex-col gap-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="text-sm text-muted-foreground">
                <Link to="/" className="hover:underline">
                  Overview
                </Link>{' '}
                / Cluster
              </p>
              <h1 className="text-2xl font-semibold tracking-tight">{cluster.displayName}</h1>
              <div className="mt-1">
                <SyncStatus cluster={cluster} />
              </div>
            </div>
            <a
              className="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm"
              href={`/api/v1/findings/export.csv${toQueryString({ clusterId: cluster.id })}`}
            >
              <Download className="size-4" aria-hidden />
              Export CSV
            </a>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatTile
              label="Occurrences"
              value={cluster.totals.occurrences}
              hint={`${formatNumber(cluster.reports)} reports`}
            />
            <StatTile label="Unique vulnerabilities" value={cluster.totals.uniqueVulnerabilities} />
            <StatTile
              label={`${SEVERITY_LABEL[topSeverity]} occurrences`}
              value={cluster.totals.bySeverity[topSeverity]}
            />
            <StatTile label="Fix available" value={cluster.totals.fixable} />
          </div>
          <Card>
            <CardHeader>
              <CardTitle>Occurrences by severity</CardTitle>
            </CardHeader>
            <CardContent>
              <SeverityBar counts={cluster.totals.bySeverity} />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Trends</CardTitle>
            </CardHeader>
            <CardContent>
              <SeverityTrend clusterId={cluster.id} />
            </CardContent>
          </Card>
          <section className="flex flex-col gap-3" aria-labelledby="namespaces-heading">
            <h2 id="namespaces-heading" className="text-lg font-semibold">
              Namespaces
            </h2>
            {namespaces.length === 0 ? (
              <EmptyState>No reports in scope for this cluster.</EmptyState>
            ) : (
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <Th>Namespace</Th>
                    <Th className="text-right">Reports</Th>
                    <Th className="text-right">Images</Th>
                    <SeverityHeaderCells />
                    <Th className="text-right">Unique</Th>
                    <Th className="text-right">Fixable</Th>
                  </tr>
                </thead>
                <tbody>
                  {namespaces.map((ns) => (
                    <tr key={ns.namespace} className={rowClass}>
                      <Td>
                        <Link
                          className="font-medium hover:underline"
                          to={`/findings${toQueryString({ clusterId: cluster.id, namespace: ns.namespace })}`}
                        >
                          {namespaceLabel(ns.namespace)}
                        </Link>
                      </Td>
                      <Td className="text-right tabular-nums">{formatNumber(ns.reports)}</Td>
                      <Td className="text-right tabular-nums">{formatNumber(ns.images)}</Td>
                      <SeverityCells counts={ns.totals.bySeverity} />
                      <Td className="text-right tabular-nums">
                        {formatNumber(ns.totals.uniqueVulnerabilities)}
                      </Td>
                      <Td className="text-right tabular-nums">{formatNumber(ns.totals.fixable)}</Td>
                    </tr>
                  ))}
                </tbody>
              </DataTable>
            )}
          </section>
        </div>
      )}
    </QueryState>
  );
}
