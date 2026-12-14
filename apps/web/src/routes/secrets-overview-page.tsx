import type { ReactNode } from 'react';
import {
  Boxes,
  FileText,
  FolderTree,
  KeyRound,
  ScanSearch,
  Server,
  type LucideIcon,
} from 'lucide-react';
import { Link } from 'react-router';
import { Panel } from '@/components/dashboard/panel';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityBadge, SeverityShareBar } from '@/components/dashboard/severity';
import { useFilterOptions } from '@/features/dashboard/queries';
import { useSecretOverview } from '@/features/secrets/queries';
import { SecretNotice } from '@/features/secrets/secret-notice';
import { secretSeverities } from '@/features/secrets/severity';
import { useSecretParams } from '@/features/secrets/use-secret-params';
import { toQueryString } from '@/lib/api';
import { formatNumber, namespaceLabel } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';
import { cn } from '@/lib/utils';

const control =
  'h-9 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

const percent = (part: number, whole: number) =>
  whole === 0 ? '0%' : `${((part / whole) * 100).toFixed(1)}%`;

/** A headline number with an icon; `children` adds a meter under it. */
function KpiTile({
  icon: Icon,
  label,
  value,
  hint,
  children,
}: {
  icon: LucideIcon;
  label: string;
  value: string;
  hint?: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex gap-3 rounded-lg border bg-card p-4">
      <span
        aria-hidden
        className="flex size-9 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground"
      >
        <Icon className="size-4" />
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-sm text-muted-foreground">{label}</p>
        <p className="mt-0.5 text-2xl font-semibold tracking-tight tabular-nums">{value}</p>
        {hint && <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>}
        {children}
      </div>
    </div>
  );
}

/** Horizontal bars from a shared baseline, scaled to the largest value; one series. */
function BarList({
  label,
  entries,
}: {
  label: string;
  entries: readonly { key: string; name: string; value: number; href: string }[];
}) {
  const max = Math.max(1, ...entries.map((entry) => entry.value));
  if (entries.length === 0) return <EmptyState>Nothing to show.</EmptyState>;
  return (
    <ul aria-label={label} className="flex flex-col gap-2.5">
      {entries.map((entry) => (
        <li
          key={entry.key}
          className="grid grid-cols-[minmax(0,10rem)_1fr_auto] items-center gap-3"
          title={`${entry.name}: ${formatNumber(entry.value)}`}
        >
          <Link to={entry.href} className="truncate text-sm hover:underline">
            {entry.name}
          </Link>
          <div className="h-2.5 rounded-sm bg-muted" aria-hidden>
            <div
              className="h-2.5 rounded-r"
              style={{
                width: `${String(Math.max(1.5, (entry.value / max) * 100))}%`,
                background: 'var(--series-1)',
              }}
            />
          </div>
          <span className="w-14 text-right text-xs text-muted-foreground tabular-nums">
            {formatNumber(entry.value)}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** Small per-severity counts with a swatch: never color alone. */
function SeverityChips({
  counts,
}: {
  counts: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN', number>;
}) {
  const present = secretSeverities(counts).filter((severity) => counts[severity] > 0);
  return (
    <span className="inline-flex flex-wrap justify-end gap-2">
      {present.map((severity) => (
        <span
          key={severity}
          className="inline-flex items-center gap-1 text-xs tabular-nums"
          title={SEVERITY_LABEL[severity]}
        >
          <span
            data-severity-mark
            aria-hidden
            className="size-2 rounded-sm"
            style={{ backgroundColor: SEVERITY_COLOR[severity] }}
          />
          <span className="sr-only">{SEVERITY_LABEL[severity]}</span>
          {formatNumber(counts[severity])}
        </span>
      ))}
    </span>
  );
}

const th = 'py-2 font-medium';
const headRow = 'border-b text-[11px] tracking-[0.06em] text-muted-foreground uppercase';

export function SecretsOverviewPage() {
  const { params, update } = useSecretParams();
  const location = { clusterId: params.clusterId, namespace: params.namespace };
  const query = useSecretOverview(location);
  const options = useFilterOptions();
  const findings = (extra: Record<string, string | undefined>) =>
    `/secrets/findings${toQueryString({ ...location, ...extra })}`;
  const namespaces = (options.data?.namespaces ?? [])
    .filter((entry) => entry.clusterId === params.clusterId && entry.namespace !== '')
    .map((entry) => entry.namespace);
  // The PDF is the exposed secrets report of one namespace, so it needs both selections.
  const pdfReady = Boolean(params.clusterId) && params.namespace !== undefined;
  const pdfHref = `/api/v1/secrets/report.pdf${toQueryString(location)}`;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Exposed secrets overview</h1>
          <p className="text-sm text-muted-foreground">
            Credentials and keys found in the images running in your clusters, from the Trivy
            Operator exposed secret reports. Secret values are always masked.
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
              title="The exposed secrets of this namespace (values masked), as a PDF"
            >
              <FileText className="size-4" aria-hidden />
              Export PDF
            </a>
          ) : (
            <span
              role="link"
              aria-disabled="true"
              title="Select a cluster and a namespace to export the exposed secrets report as PDF"
              className="inline-flex h-9 cursor-not-allowed items-center gap-2 rounded-md border px-3 text-sm text-muted-foreground opacity-60"
            >
              <FileText className="size-4" aria-hidden />
              Export PDF
            </span>
          )}
        </div>
      </div>
      <SecretNotice />
      <QueryState query={query} label="the exposed secrets overview">
        {(data) => {
          if (data.totals.scannedWorkloads === 0) {
            return (
              <EmptyState>
                No exposed secret reports yet. They appear after the next sync of a cluster whose
                Trivy Operator scans for secrets.
              </EmptyState>
            );
          }
          const severities = secretSeverities(data.bySeverity);
          const clean = data.totals.scannedWorkloads - data.totals.workloads;
          return (
            <div className="flex flex-col gap-6">
              <div
                className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5"
                data-testid="secret-totals"
              >
                <KpiTile
                  icon={KeyRound}
                  label="Exposed secrets"
                  value={formatNumber(data.totals.secrets)}
                  hint={`${formatNumber(data.totals.rules)} distinct rules`}
                />
                <KpiTile
                  icon={Boxes}
                  label="Images with secrets"
                  value={formatNumber(data.totals.images)}
                  hint={`In ${formatNumber(data.totals.workloads)} workloads`}
                />
                <KpiTile
                  icon={ScanSearch}
                  label="Workloads without secrets"
                  value={percent(clean, data.totals.scannedWorkloads)}
                  hint={`${formatNumber(clean)} of ${formatNumber(data.totals.scannedWorkloads)} scanned`}
                >
                  <div
                    className="mt-2 h-1.5 rounded-sm bg-muted"
                    role="meter"
                    aria-label="Scanned workloads without exposed secrets"
                    aria-valuemin={0}
                    aria-valuemax={data.totals.scannedWorkloads}
                    aria-valuenow={clean}
                  >
                    <div
                      className="h-1.5 rounded-r"
                      style={{
                        width: percent(clean, data.totals.scannedWorkloads),
                        background: 'var(--series-1)',
                      }}
                    />
                  </div>
                </KpiTile>
                <KpiTile
                  icon={FolderTree}
                  label="Namespaces"
                  value={formatNumber(data.totals.namespaces)}
                  hint="With exposed secrets"
                />
                <KpiTile
                  icon={Server}
                  label="Clusters"
                  value={formatNumber(data.totals.clusters)}
                  hint="With exposed secrets"
                />
              </div>
              {data.totals.secrets === 0 ? (
                <EmptyState>
                  No exposed secrets in the scanned workloads. Nothing to rotate.
                </EmptyState>
              ) : (
                <>
                  <Panel title="By severity" meta="Share of all exposed secrets">
                    <SeverityShareBar
                      counts={data.bySeverity}
                      severities={severities}
                      emptyLabel="No exposed secrets"
                    />
                  </Panel>
                  <div className="grid gap-4 lg:grid-cols-2">
                    <Panel title="By category" meta="Top 10">
                      <BarList
                        label="Exposed secrets by category"
                        entries={data.byCategory.map((entry) => ({
                          key: entry.category,
                          name: entry.category,
                          value: entry.secrets,
                          href: findings({ category: entry.category }),
                        }))}
                      />
                    </Panel>
                    <Panel title="Most affected namespaces" meta="Top 10">
                      <BarList
                        label="Exposed secrets by namespace"
                        entries={data.topNamespaces.map((entry) => ({
                          key: `${entry.clusterId}/${entry.namespace}`,
                          name: params.clusterId
                            ? namespaceLabel(entry.namespace)
                            : `${entry.clusterName} / ${namespaceLabel(entry.namespace)}`,
                          value: entry.secrets,
                          href: `/secrets/findings${toQueryString({
                            clusterId: entry.clusterId,
                            namespace: entry.namespace,
                          })}`,
                        }))}
                      />
                    </Panel>
                  </div>
                  <div className="grid gap-4 xl:grid-cols-2">
                    <Panel title="Rules matched most" meta="By exposed secrets" bodyClassName="p-0">
                      <table className="w-full text-sm" aria-label="Rules matched most">
                        <thead>
                          <tr className={headRow}>
                            <th scope="col" className={cn(th, 'pl-4 text-left')}>
                              Rule
                            </th>
                            <th scope="col" className={cn(th, 'text-left')}>
                              Severity
                            </th>
                            <th scope="col" className={cn(th, 'text-right')}>
                              Images
                            </th>
                            <th scope="col" className={cn(th, 'pr-4 text-right')}>
                              Secrets
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {data.topRules.map((rule) => (
                            <tr
                              key={rule.ruleId}
                              className="border-b last:border-b-0 hover:bg-muted/40"
                            >
                              <td className="py-2 pl-4">
                                <Link
                                  to={findings({ ruleId: rule.ruleId })}
                                  className="hover:underline"
                                >
                                  {rule.title}
                                </Link>
                                <div className="text-xs text-muted-foreground">{rule.category}</div>
                              </td>
                              <td className="py-2">
                                <SeverityBadge severity={rule.severity} />
                              </td>
                              <td className="py-2 text-right tabular-nums">
                                {formatNumber(rule.images)}
                              </td>
                              <td className="py-2 pr-4 text-right tabular-nums">
                                {formatNumber(rule.secrets)}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </Panel>
                    <Panel
                      title="Most affected images"
                      meta="By exposed secrets"
                      bodyClassName="p-0"
                    >
                      <table
                        className="w-full table-fixed text-sm"
                        aria-label="Most affected images"
                      >
                        <thead>
                          <tr className={headRow}>
                            <th scope="col" className={cn(th, 'pl-4 text-left')}>
                              Image
                            </th>
                            <th scope="col" className={cn(th, 'w-24 text-right')}>
                              Workloads
                            </th>
                            <th scope="col" className={cn(th, 'w-44 pr-4 text-right')}>
                              Secrets by severity
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {data.topImages.map((image) => (
                            <tr
                              key={image.id}
                              className="border-b last:border-b-0 hover:bg-muted/40"
                            >
                              <td className="py-2 pl-4">
                                <Link
                                  to={`/images/${image.id}?tab=secrets`}
                                  className="block truncate font-mono text-xs hover:underline"
                                  title={image.reference}
                                >
                                  {image.reference}
                                </Link>
                              </td>
                              <td className="py-2 text-right tabular-nums">
                                {formatNumber(image.workloads)}
                              </td>
                              <td className="py-2 pr-4 text-right">
                                <SeverityChips counts={image.bySeverity} />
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
