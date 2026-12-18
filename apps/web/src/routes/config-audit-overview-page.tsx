import {
  ClipboardCheck,
  FileText,
  FolderTree,
  ListChecks,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router';
import {
  BarList,
  KpiMeter,
  KpiTile,
  percent,
  SeverityChips,
} from '@/components/dashboard/overview-widgets';
import { Panel } from '@/components/dashboard/panel';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityBadge, SeverityShareBar } from '@/components/dashboard/severity';
import { ConfigAuditNotice } from '@/features/config-audit/config-audit-notice';
import {
  useConfigAuditFilterOptions,
  useConfigAuditOverview,
} from '@/features/config-audit/queries';
import { configAuditSeverities } from '@/features/config-audit/severity';
import { useConfigAuditParams } from '@/features/config-audit/use-config-audit-params';
import { useFilterOptions } from '@/features/dashboard/queries';
import { toQueryString } from '@/lib/api';
import { formatNumber, namespaceLabel } from '@/lib/format';
import { cn } from '@/lib/utils';

const control =
  'h-9 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

const th = 'py-2 font-medium';
const headRow = 'border-b text-[11px] tracking-[0.06em] text-muted-foreground uppercase';

export function ConfigAuditOverviewPage() {
  const { params, update } = useConfigAuditParams();
  const location = { clusterId: params.clusterId, namespace: params.namespace };
  const query = useConfigAuditOverview(location);
  const options = useFilterOptions();
  const auditOptions = useConfigAuditFilterOptions({ clusterId: params.clusterId });
  const findings = (extra: Record<string, string | undefined>) =>
    `/config-audit/findings${toQueryString({ ...location, ...extra })}`;
  const namespaces = (auditOptions.data?.namespaces ?? [])
    .filter((entry) => entry.clusterId === params.clusterId && entry.namespace !== '')
    .map((entry) => entry.namespace);
  // The PDF is the config audit report of one namespace, so it needs both selections.
  const pdfReady = Boolean(params.clusterId) && Boolean(params.namespace);
  const pdfHref = `/api/v1/config-audit/report.pdf${toQueryString(location)}`;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Config audit overview</h1>
          <p className="text-sm text-muted-foreground">
            Misconfigurations of the Kubernetes resources in your clusters, from the Trivy Operator
            config audit reports.
          </p>
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Cluster
            <select
              className={control}
              value={params.clusterId ?? ''}
              onChange={(event) => {
                update({ clusterId: event.target.value || undefined, namespace: undefined });
              }}
            >
              <option value="">All clusters</option>
              {(options.data?.clusters ?? []).map((cluster) => (
                <option key={cluster.id} value={cluster.id}>
                  {cluster.displayName}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Namespace
            <select
              className={control}
              disabled={!params.clusterId}
              value={params.namespace ?? '*'}
              onChange={(event) => {
                const value = event.target.value;
                update({ namespace: value === '*' ? undefined : value });
              }}
            >
              <option value="*">All namespaces</option>
              {namespaces.map((namespace) => (
                <option key={namespace} value={namespace}>
                  {namespaceLabel(namespace)}
                </option>
              ))}
            </select>
          </label>
          {pdfReady ? (
            <a
              className="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm"
              href={pdfHref}
              title="The config audit of this namespace, as a PDF"
            >
              <FileText className="size-4" aria-hidden />
              Export PDF
            </a>
          ) : (
            <span
              role="link"
              aria-disabled="true"
              title="Select a cluster and a namespace to export the config audit report as PDF"
              className="inline-flex h-9 cursor-not-allowed items-center gap-2 rounded-md border px-3 text-sm text-muted-foreground opacity-60"
            >
              <FileText className="size-4" aria-hidden />
              Export PDF
            </span>
          )}
        </div>
      </div>
      <ConfigAuditNotice />
      <QueryState query={query} label="the config audit overview">
        {(data) => {
          if (data.totals.scannedResources === 0) {
            return (
              <EmptyState>
                No config audit reports yet. They appear after the next sync of a cluster whose
                Trivy Operator runs its config audit scanner.
              </EmptyState>
            );
          }
          const severities = configAuditSeverities(data.bySeverity);
          const passing = data.totals.scannedResources - data.totals.resources;
          return (
            <div className="flex flex-col gap-6">
              <div
                className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5"
                data-testid="config-audit-totals"
              >
                <KpiTile
                  icon={ClipboardCheck}
                  label="Failed checks"
                  value={formatNumber(data.totals.failedChecks)}
                  hint={`${formatNumber(data.totals.checks)} distinct checks`}
                />
                <KpiTile
                  icon={ListChecks}
                  label="Resources with failures"
                  value={formatNumber(data.totals.resources)}
                  hint={`Of ${formatNumber(data.totals.scannedResources)} audited`}
                />
                <KpiTile
                  icon={ShieldCheck}
                  label="Resources passing"
                  value={percent(passing, data.totals.scannedResources)}
                  hint={`${formatNumber(passing)} of ${formatNumber(data.totals.scannedResources)} audited`}
                >
                  <KpiMeter
                    label="Audited resources without failed checks"
                    part={passing}
                    whole={data.totals.scannedResources}
                  />
                </KpiTile>
                <KpiTile
                  icon={FolderTree}
                  label="Namespaces"
                  value={formatNumber(data.totals.namespaces)}
                  hint="With failed checks"
                />
                <KpiTile
                  icon={Server}
                  label="Clusters"
                  value={formatNumber(data.totals.clusters)}
                  hint="With failed checks"
                />
              </div>
              {data.totals.failedChecks === 0 ? (
                <EmptyState>Every audited resource passed its checks.</EmptyState>
              ) : (
                <>
                  <Panel title="By severity" meta="Share of all failed checks">
                    <SeverityShareBar
                      counts={data.bySeverity}
                      severities={severities}
                      emptyLabel="No failed checks"
                    />
                  </Panel>
                  <div className="grid gap-4 lg:grid-cols-2">
                    <Panel title="By resource kind" meta="Failed checks, top 10">
                      <BarList
                        label="Failed checks by resource kind"
                        entries={data.byKind.map((entry) => ({
                          key: entry.kind,
                          name: entry.kind,
                          value: entry.failedChecks,
                          href: findings({ kind: entry.kind }),
                        }))}
                      />
                    </Panel>
                    <Panel title="Most affected namespaces" meta="Top 10">
                      <BarList
                        label="Failed checks by namespace"
                        entries={data.topNamespaces.map((entry) => ({
                          key: `${entry.clusterId}/${entry.namespace}`,
                          name: params.clusterId
                            ? namespaceLabel(entry.namespace)
                            : `${entry.clusterName} / ${namespaceLabel(entry.namespace)}`,
                          value: entry.failedChecks,
                          href: `/config-audit/findings${toQueryString({
                            clusterId: entry.clusterId,
                            namespace: entry.namespace,
                          })}`,
                        }))}
                      />
                    </Panel>
                  </div>
                  <div className="grid gap-4 xl:grid-cols-2">
                    <Panel title="Checks failed most" meta="By resources" bodyClassName="p-0">
                      <table className="w-full text-sm" aria-label="Checks failed most">
                        <thead>
                          <tr className={headRow}>
                            <th scope="col" className={cn(th, 'pl-4 text-left')}>
                              Check
                            </th>
                            <th scope="col" className={cn(th, 'text-left')}>
                              Severity
                            </th>
                            <th scope="col" className={cn(th, 'pr-4 text-right')}>
                              Resources
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {data.topChecks.map((check) => (
                            <tr
                              key={check.checkId}
                              className="border-b last:border-b-0 hover:bg-muted/40"
                            >
                              <td className="py-2 pl-4">
                                <Link
                                  to={findings({ checkId: check.checkId })}
                                  className="hover:underline"
                                >
                                  {check.title}
                                </Link>
                                <div className="font-mono text-xs text-muted-foreground">
                                  {check.checkId}
                                </div>
                              </td>
                              <td className="py-2">
                                <SeverityBadge severity={check.severity} />
                              </td>
                              <td className="py-2 pr-4 text-right tabular-nums">
                                {formatNumber(check.resources)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </Panel>
                    <Panel
                      title="Most affected resources"
                      meta="By failed checks"
                      bodyClassName="p-0"
                    >
                      <table
                        className="w-full table-fixed text-sm"
                        aria-label="Most affected resources"
                      >
                        <thead>
                          <tr className={headRow}>
                            <th scope="col" className={cn(th, 'pl-4 text-left')}>
                              Resource
                            </th>
                            <th scope="col" className={cn(th, 'w-20 text-right')}>
                              Failed
                            </th>
                            <th scope="col" className={cn(th, 'w-44 pr-4 text-right')}>
                              By severity
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {data.topResources.map((resource) => (
                            <tr
                              key={resource.id}
                              className="border-b last:border-b-0 hover:bg-muted/40"
                            >
                              <td className="py-2 pl-4">
                                <Link
                                  to={`/config-audit/findings${toQueryString({ resourceId: resource.id })}`}
                                  className="block truncate hover:underline"
                                  title={`${resource.kind} ${resource.name}`}
                                >
                                  {resource.name}
                                </Link>
                                <div className="truncate text-xs text-muted-foreground">
                                  {resource.kind} · {namespaceLabel(resource.namespace)}
                                  {params.clusterId ? '' : ` · ${resource.clusterName}`}
                                </div>
                              </td>
                              <td className="py-2 text-right tabular-nums">
                                {formatNumber(resource.failedChecks)}
                              </td>
                              <td className="py-2 pr-4 text-right">
                                <SeverityChips
                                  counts={resource.bySeverity}
                                  severities={configAuditSeverities(resource.bySeverity)}
                                />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </Panel>
                  </div>
                </>
              )}
            </div>
          );
        }}
      </QueryState>
    </div>
  );
}
