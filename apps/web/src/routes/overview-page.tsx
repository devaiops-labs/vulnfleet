import { Link, useSearchParams } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { Panel } from '@/components/dashboard/panel';
import { formatShare, SeverityCells, SeverityHeaderCells } from '@/components/dashboard/severity';
import { Card, CardContent } from '@/components/ui/card';
import { ExposurePanels, KeyFigures } from '@/features/dashboard/overview-board';
import { useBranding } from '@/features/branding/branding';
import { useFilterOptions, useOverview } from '@/features/dashboard/queries';
import { TopImages, TopNamespaces } from '@/features/dashboard/rankings';
import { SeverityTrend } from '@/features/dashboard/severity-trend';
import { SyncStatus } from '@/features/dashboard/sync-status';
import { useCurrentUser } from '@/features/auth/queries';
import { useVulnerabilitySettings } from '@/features/settings/queries';
import { formatNumber } from '@/lib/format';
import { SEVERITY_LABEL } from '@/lib/severity';

/** What the numbers include: counted severities, suppressions, and namespace exclusions. */
function CountingNote() {
  const settings = useVulnerabilitySettings();
  const me = useCurrentUser();
  if (!settings.data) return null;
  const { severities, activeSuppressions, namespaceExclusions } = settings.data;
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
      {namespaceExclusions > 0 &&
        `${activeSuppressions > 0 ? ' and' : ', without'} ${formatNumber(namespaceExclusions)} excluded ${namespaceExclusions === 1 ? 'namespace' : 'namespaces'}`}
      .{' '}
      {me.data?.isPlatformAdmin && (
        <Link to="/system/settings/severities" className="underline underline-offset-2">
          Change
        </Link>
      )}
    </p>
  );
}

/** A cluster's part of the occurrences in view, as a thin bar and a percentage. */
function ShareMeter({ part, total }: { part: number; total: number }) {
  const ratio = total > 0 ? part / total : 0;
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted" aria-hidden>
        <div className="h-full rounded-full bg-series-1" style={{ width: `${ratio * 100}%` }} />
      </div>
      <span className="w-10 text-right text-xs text-muted-foreground tabular-nums">
        {formatShare(part, total)}
      </span>
    </div>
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
              <ExposurePanels overview={overview} clusterId={clusterId} />
              <KeyFigures overview={overview} clusterId={clusterId} />
              <Panel title="Trends" meta="Daily snapshots, UTC">
                <SeverityTrend {...(clusterId ? { clusterId } : {})} />
              </Panel>
              <div className="grid gap-4 lg:grid-cols-2">
                <TopNamespaces
                  namespaces={overview.topNamespaces}
                  total={overview.totals.occurrences}
                />
                <TopImages
                  {...(clusterId ? { clusterId } : {})}
                  total={overview.totals.occurrences}
                />
              </div>
              <Panel
                title="Clusters"
                meta={`${formatNumber(overview.clusters.length)} in view`}
                bodyClassName="p-0"
              >
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b text-[11px] tracking-[0.06em] text-muted-foreground uppercase">
                        <th scope="col" className="px-4 py-2 text-left font-medium">
                          Cluster
                        </th>
                        <th scope="col" className="px-3 py-2 text-left font-medium">
                          Data
                        </th>
                        <th scope="col" className="px-3 py-2 text-right font-medium">
                          Namespaces
                        </th>
                        <SeverityHeaderCells />
                        <th scope="col" className="px-3 py-2 text-right font-medium">
                          Occurrences
                        </th>
                        <th scope="col" className="px-3 py-2 text-right font-medium">
                          Unique
                        </th>
                        <th scope="col" className="w-48 px-4 py-2 text-left font-medium">
                          Share of exposure
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {overview.clusters.map((cluster) => (
                        <tr key={cluster.id} className="border-b last:border-b-0 hover:bg-muted/40">
                          <td className="px-4 py-2.5 align-top">
                            <Link
                              to={`/clusters/${cluster.id}`}
                              className="font-medium hover:underline"
                            >
                              {cluster.displayName}
                            </Link>
                            <div className="text-xs text-muted-foreground">{cluster.name}</div>
                          </td>
                          <td className="px-3 py-2.5 align-top">
                            <SyncStatus cluster={cluster} />
                          </td>
                          <td className="px-3 py-2.5 text-right align-top tabular-nums">
                            {formatNumber(cluster.namespaces)}
                          </td>
                          <SeverityCells counts={cluster.totals.bySeverity} />
                          <td className="px-3 py-2.5 text-right align-top font-medium tabular-nums">
                            {formatNumber(cluster.totals.occurrences)}
                          </td>
                          <td className="px-3 py-2.5 text-right align-top tabular-nums">
                            {formatNumber(cluster.totals.uniqueVulnerabilities)}
                          </td>
                          <td className="px-4 py-2.5 align-top">
                            <ShareMeter
                              part={cluster.totals.occurrences}
                              total={overview.totals.occurrences}
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
            </>
          )
        }
      </QueryState>
    </div>
  );
}
