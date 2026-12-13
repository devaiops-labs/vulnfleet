import type { ReactNode } from 'react';
import {
  Boxes,
  FileText,
  Package,
  Scale,
  Server,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';
import { NO_LICENSE, SBOM_TYPE_ORDER, type SbomOverview } from '@vulnfleet/shared';
import { Link } from 'react-router';
import { Panel } from '@/components/dashboard/panel';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { useFilterOptions } from '@/features/dashboard/queries';
import { useSbomOverview } from '@/features/sbom/queries';
import { SbomNotice } from '@/features/sbom/sbom-notice';
import { useSbomParams } from '@/features/sbom/use-sbom-params';
import { toQueryString } from '@/lib/api';
import { formatNumber, namespaceLabel } from '@/lib/format';
import { cn } from '@/lib/utils';

const control =
  'h-9 rounded-md border bg-background px-2 text-sm focus-visible:outline-2 focus-visible:outline-ring';

/** Fixed colors of the component types (index.css --series-*), "Other" in gray. */
const TYPE_COLOR: Record<string, string> = Object.fromEntries(
  SBOM_TYPE_ORDER.map((type, index) => [type, `var(--series-${String(index + 1)})`]),
);
const OTHER_COLOR = 'var(--series-other)';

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

interface Part {
  key: string;
  name: string;
  value: number;
  color: string;
  href: string;
}

/** Component types largest first, each known type with its fixed color, the rest as Other. */
function typeParts(
  byType: SbomOverview['byType'],
  href: (type: string | undefined) => string,
): Part[] {
  const parts: Part[] = [];
  let other = 0;
  for (const entry of byType) {
    const color = TYPE_COLOR[entry.type];
    if (color) {
      parts.push({
        key: entry.type,
        name: entry.type,
        value: entry.components,
        color,
        href: href(entry.type),
      });
    } else {
      other += entry.components;
    }
  }
  if (other > 0) {
    parts.push({
      key: 'other',
      name: 'Other',
      value: other,
      color: OTHER_COLOR,
      href: href(undefined),
    });
  }
  return parts;
}

/** Parts of one bar with 2px gaps, and a legend with names, counts, and shares. */
function Composition({ parts, label }: { parts: readonly Part[]; label: string }) {
  const total = parts.reduce((sum, part) => sum + part.value, 0);
  if (total === 0) return <EmptyState>Nothing to show.</EmptyState>;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex h-4 w-full gap-0.5" role="img" aria-label={label}>
        {parts.map((part) => (
          <div
            key={part.key}
            title={`${part.name}: ${formatNumber(part.value)} (${percent(part.value, total)})`}
            className="h-full min-w-1 first:rounded-l last:rounded-r"
            style={{ width: `${String((part.value / total) * 100)}%`, background: part.color }}
          />
        ))}
      </div>
      <ul
        aria-label={`${label} legend`}
        className="grid gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-3"
      >
        {parts.map((part) => (
          <li key={part.key} className="flex items-center gap-2 text-sm">
            <span
              aria-hidden
              className="size-2.5 shrink-0 rounded-sm"
              style={{ background: part.color }}
            />
            <Link to={part.href} className="min-w-0 truncate hover:underline" title={part.name}>
              {part.name}
            </Link>
            <span className="ml-auto text-xs text-muted-foreground tabular-nums">
              {formatNumber(part.value)} · {percent(part.value, total)}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Horizontal bars from a shared baseline, scaled to the largest value; one series. */
function BarList({
  label,
  entries,
}: {
  label: string;
  entries: readonly { key: string; name: string; value: number; href: string; muted?: boolean }[];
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
                background: entry.muted ? OTHER_COLOR : 'var(--series-1)',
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

/** A number with a thin bar relative to the largest value of its column. */
function InlineBar({ value, max }: { value: number; max: number }) {
  return (
    <div className="flex items-center justify-end gap-2">
      <span className="tabular-nums">{formatNumber(value)}</span>
      <div className="hidden h-1.5 w-20 rounded-sm bg-muted sm:block" aria-hidden>
        <div
          className="h-1.5 rounded-r"
          style={{
            width: `${String(Math.max(3, (value / Math.max(1, max)) * 100))}%`,
            background: 'var(--series-1)',
          }}
        />
      </div>
    </div>
  );
}

const th = 'py-2 font-medium';
const headRow = 'border-b text-[11px] tracking-[0.06em] text-muted-foreground uppercase';

export function SbomOverviewPage() {
  const { params, update } = useSbomParams();
  const location = { clusterId: params.clusterId, namespace: params.namespace };
  const query = useSbomOverview(location);
  const options = useFilterOptions();
  const components = (extra: Record<string, string | undefined>) =>
    `/sbom/components${toQueryString({ ...location, ...extra })}`;
  const namespaces = (options.data?.namespaces ?? [])
    .filter((entry) => entry.clusterId === params.clusterId)
    .map((entry) => entry.namespace);
  // The PDF is the complete SBOM of one namespace, so it needs both selections.
  const pdfReady = Boolean(params.clusterId) && params.namespace !== undefined;
  const pdfHref = `/api/v1/sbom/report.pdf${toQueryString(location)}`;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">SBOM overview</h1>
          <p className="text-sm text-muted-foreground">
            Software components of the images running in your clusters, from the Trivy Operator SBOM
            reports.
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
              title="The complete SBOM of this namespace (every image and component), as a PDF"
            >
              <FileText className="size-4" aria-hidden />
              Export PDF
            </a>
          ) : (
            <span
              role="link"
              aria-disabled="true"
              title="Select a cluster and a namespace to export the SBOM report as PDF"
              className="inline-flex h-9 cursor-not-allowed items-center gap-2 rounded-md border px-3 text-sm text-muted-foreground opacity-60"
            >
              <FileText className="size-4" aria-hidden />
              Export PDF
            </span>
          )}
        </div>
      </div>
      <SbomNotice />
      <QueryState query={query} label="the SBOM overview">
        {(data) => {
          if (data.totals.images === 0) {
            return (
              <EmptyState>
                No SBOM reports yet. They appear after the next sync of a cluster whose Trivy
                Operator generates SBOMs.
              </EmptyState>
            );
          }
          const licensed = data.totals.components - data.withoutLicense;
          return (
            <div className="flex flex-col gap-6">
              <div
                className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5"
                data-testid="sbom-totals"
              >
                <KpiTile
                  icon={Boxes}
                  label="Images with SBOM"
                  value={formatNumber(data.totals.images)}
                  hint={`In ${formatNumber(data.totals.workloads)} workloads`}
                />
                <KpiTile
                  icon={Server}
                  label="Clusters"
                  value={formatNumber(data.totals.clusters)}
                  hint="With SBOM reports"
                />
                <KpiTile
                  icon={Package}
                  label="Components"
                  value={formatNumber(data.totals.components)}
                  hint={`${formatNumber(data.totals.uniqueComponents)} unique names and versions`}
                />
                <KpiTile
                  icon={Scale}
                  label="Licenses"
                  value={formatNumber(data.totals.licenses)}
                  hint={`${formatNumber(data.withoutLicense)} components without a license`}
                />
                <KpiTile
                  icon={ShieldCheck}
                  label="License coverage"
                  value={percent(licensed, data.totals.components)}
                >
                  <div
                    className="mt-2 h-1.5 rounded-sm bg-muted"
                    role="meter"
                    aria-label="Components with a license"
                    aria-valuemin={0}
                    aria-valuemax={data.totals.components}
                    aria-valuenow={licensed}
                  >
                    <div
                      className="h-1.5 rounded-r"
                      style={{
                        width: percent(licensed, data.totals.components),
                        background: 'var(--series-1)',
                      }}
                    />
                  </div>
                </KpiTile>
              </div>
              <Panel title="Components by type" meta="Share of all components">
                <Composition
                  label="Components by type"
                  parts={typeParts(data.byType, (type) => components({ type }))}
                />
              </Panel>
              <div className="grid gap-4 lg:grid-cols-2">
                <Panel title="By ecosystem" meta="Top 10">
                  <BarList
                    label="Components by ecosystem"
                    entries={data.byEcosystem.map((entry) => ({
                      key: entry.ecosystem,
                      name: entry.ecosystem,
                      value: entry.components,
                      href: components({ ecosystem: entry.ecosystem }),
                    }))}
                  />
                </Panel>
                <Panel title="By license" meta="Top 10">
                  <BarList
                    label="Components by license"
                    entries={[
                      ...data.byLicense.map((entry) => ({
                        key: entry.license,
                        name: entry.license,
                        value: entry.components,
                        href: components({ license: entry.license }),
                      })),
                      ...(data.withoutLicense > 0
                        ? [
                            {
                              key: NO_LICENSE,
                              name: 'No license',
                              value: data.withoutLicense,
                              href: components({ license: NO_LICENSE }),
                              muted: true,
                            },
                          ]
                        : []),
                    ]}
                  />
                </Panel>
              </div>
              <div className="grid gap-4 xl:grid-cols-2">
                <Panel title="Most used components" meta="By images" bodyClassName="p-0">
                  <table className="w-full text-sm" aria-label="Most used components">
                    <thead>
                      <tr className={headRow}>
                        <th scope="col" className={cn(th, 'pl-4 text-left')}>
                          Component
                        </th>
                        <th scope="col" className={cn(th, 'text-left')}>
                          Ecosystems
                        </th>
                        <th scope="col" className={cn(th, 'text-right')}>
                          Versions
                        </th>
                        <th scope="col" className={cn(th, 'pr-4 text-right')}>
                          Images
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.topComponents.map((entry) => (
                        <tr
                          key={`${entry.group ?? ''}/${entry.name}`}
                          className="border-b last:border-b-0 hover:bg-muted/40"
                        >
                          <td className="py-2 pl-4">
                            <Link
                              to={components({ q: entry.name })}
                              className="font-mono text-xs hover:underline"
                            >
                              {entry.group ? `${entry.group}/` : ''}
                              {entry.name}
                            </Link>
                          </td>
                          <td className="py-2 text-xs text-muted-foreground">
                            {entry.ecosystems.join(', ') || '—'}
                          </td>
                          <td className="py-2 text-right tabular-nums">
                            {formatNumber(entry.versions)}
                          </td>
                          <td className="py-2 pr-4">
                            <InlineBar value={entry.images} max={data.totals.images} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </Panel>
                <Panel title="Largest images" meta="By components" bodyClassName="p-0">
                  <table className="w-full table-fixed text-sm" aria-label="Largest images">
                    <thead>
                      <tr className={headRow}>
                        <th scope="col" className={cn(th, 'pl-4 text-left')}>
                          Image
                        </th>
                        <th scope="col" className={cn(th, 'w-24 text-right')}>
                          Workloads
                        </th>
                        <th scope="col" className={cn(th, 'w-40 pr-4 text-right')}>
                          Components
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.largestImages.map((image) => (
                        <tr key={image.id} className="border-b last:border-b-0 hover:bg-muted/40">
                          <td className="py-2 pl-4">
                            <Link
                              to={`/images/${image.id}?tab=sbom`}
                              className="block truncate font-mono text-xs hover:underline"
                              title={image.reference}
                            >
                              {image.reference}
                            </Link>
                          </td>
                          <td className="py-2 text-right tabular-nums">
                            {formatNumber(image.workloads)}
                          </td>
                          <td className="py-2 pr-4">
                            <InlineBar
                              value={image.components}
                              max={data.largestImages[0]?.components ?? 1}
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </Panel>
              </div>
            </div>
          );
        }}
      </QueryState>
    </div>
  );
}
