import { Download } from 'lucide-react';
import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { EcosystemTag, FixedVersion } from '@/components/dashboard/package';
import { SeverityBadge } from '@/components/dashboard/severity';
import {
  DataTable,
  Pagination,
  rowClass,
  SortableTh,
  Td,
  Th,
  theadClass,
} from '@/components/dashboard/table';
import {
  EmailReportButton,
  EmailReportForm,
  PdfReportLink,
} from '@/features/dashboard/email-report';
import { FilterBar } from '@/features/dashboard/filter-bar';
import { ImageContext, VulnerabilityFilterChip } from '@/features/dashboard/finding-context';
import { useFindings, useImage } from '@/features/dashboard/queries';
import { useListParams } from '@/features/dashboard/use-list-params';
import { toQueryString } from '@/lib/api';
import { formatDate, namespaceLabel } from '@/lib/format';

const DEFAULT_SORT = '-severity';

export function FindingsPage() {
  const { params, update } = useListParams();
  const [search, setSearch] = useSearchParams();
  const extra = {
    vulnerabilityId: search.get('vulnerabilityId') ?? undefined,
    imageId: search.get('imageId') ?? undefined,
  };
  const query = useFindings(params, extra);
  const [emailing, setEmailing] = useState(false);
  const reportFilters = { params, ...extra };
  const canEmail = Boolean(params.clusterId) && Boolean(params.namespace);
  // Same query as ImageContext (shared cache): hide the list when the image is not visible.
  const image = useImage(extra.imageId);
  const clear = (key: 'imageId' | 'vulnerabilityId') => {
    setSearch((current) => {
      const next = new URLSearchParams(current);
      next.delete(key);
      next.delete('page');
      return next;
    });
  };
  const sort = params.sort ?? DEFAULT_SORT;
  const exportHref = `/api/v1/findings/export.csv${toQueryString({
    clusterId: params.clusterId,
    namespace: params.namespace,
    severity: params.severity,
    fixable: params.fixable,
    q: params.q,
    sort: params.sort,
    ...extra,
  })}`;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Findings</h1>
          <p className="text-sm text-muted-foreground">
            Each row is one vulnerability in one package of one workload.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <EmailReportButton
            filters={reportFilters}
            open={emailing && canEmail}
            onToggle={() => {
              setEmailing((value) => !value);
            }}
          />
          <PdfReportLink filters={reportFilters} />
          <a
            className="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm"
            href={exportHref}
          >
            <Download className="size-4" aria-hidden />
            Export CSV
          </a>
        </div>
      </div>
      {emailing && canEmail && (
        <EmailReportForm
          // Starts over when the filters change.
          key={`${params.clusterId ?? ''}/${params.namespace ?? ''}`}
          filters={reportFilters}
          onDone={() => {
            setEmailing(false);
          }}
        />
      )}
      {extra.imageId !== undefined && (
        <ImageContext
          imageId={extra.imageId}
          onClear={() => {
            clear('imageId');
          }}
        />
      )}
      {extra.vulnerabilityId !== undefined && (
        <VulnerabilityFilterChip
          id={extra.vulnerabilityId}
          onClear={() => {
            clear('vulnerabilityId');
          }}
        />
      )}
      <FilterBar searchPlaceholder="CVE id, package, workload, or image" />
      {image.isError ? null : (
        <QueryState query={query} label="findings">
          {(data) =>
            data.items.length === 0 ? (
              <EmptyState>No findings match these filters.</EmptyState>
            ) : (
              <div className="flex flex-col gap-3">
                <DataTable>
                  <thead className={theadClass}>
                    <tr>
                      <SortableTh
                        field="severity"
                        sort={sort}
                        defaultDescending
                        onSort={(s) => {
                          update({ sort: s });
                        }}
                      >
                        Severity
                      </SortableTh>
                      <SortableTh
                        field="vulnerabilityId"
                        sort={sort}
                        onSort={(s) => {
                          update({ sort: s });
                        }}
                      >
                        Vulnerability
                      </SortableTh>
                      <SortableTh
                        field="packageName"
                        sort={sort}
                        onSort={(s) => {
                          update({ sort: s });
                        }}
                      >
                        Package
                      </SortableTh>
                      <Th>Installed</Th>
                      <Th>Fixed in</Th>
                      <SortableTh
                        field="resourceName"
                        sort={sort}
                        onSort={(s) => {
                          update({ sort: s });
                        }}
                      >
                        Workload
                      </SortableTh>
                      <SortableTh
                        field="namespace"
                        sort={sort}
                        onSort={(s) => {
                          update({ sort: s });
                        }}
                      >
                        Location
                      </SortableTh>
                      <Th>Image</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((f) => (
                      <tr key={f.id} className={rowClass}>
                        <Td>
                          <SeverityBadge severity={f.severity} />
                          {f.score !== null && (
                            <div className="text-xs text-muted-foreground tabular-nums">
                              Score {f.score.toFixed(1)}
                            </div>
                          )}
                        </Td>
                        <Td>
                          <Link
                            to={`/vulnerabilities/${encodeURIComponent(f.vulnerabilityId)}`}
                            className="font-medium hover:underline"
                          >
                            {f.vulnerabilityId}
                          </Link>
                          {f.title && (
                            <div
                              className="max-w-xs truncate text-xs text-muted-foreground 2xl:max-w-md"
                              title={f.title}
                            >
                              {f.title}
                            </div>
                          )}
                          {f.publishedAt && (
                            <div className="text-xs text-muted-foreground">
                              Published {formatDate(f.publishedAt)}
                            </div>
                          )}
                        </Td>
                        <Td>
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-xs" title={f.packagePurl ?? undefined}>
                              {f.packageName}
                            </span>
                            <EcosystemTag ecosystem={f.packageEcosystem} />
                          </div>
                          {f.target && (
                            <div
                              className="max-w-xs truncate text-xs text-muted-foreground"
                              title={f.target}
                            >
                              {f.target}
                            </div>
                          )}
                        </Td>
                        <Td className="font-mono text-xs">{f.installedVersion || '—'}</Td>
                        <Td>
                          <FixedVersion version={f.fixedVersion} />
                        </Td>
                        <Td>
                          <div>{f.resourceName}</div>
                          <div className="text-xs text-muted-foreground">
                            {f.resourceKind}
                            {f.containerName && ` · ${f.containerName}`}
                          </div>
                        </Td>
                        <Td>
                          <div>{namespaceLabel(f.namespace)}</div>
                          <div className="text-xs text-muted-foreground">{f.clusterName}</div>
                        </Td>
                        <Td className="max-w-xs 2xl:max-w-md">
                          <div className="truncate font-mono text-xs" title={f.image}>
                            {f.image}
                          </div>
                          {f.os && <div className="text-xs text-muted-foreground">{f.os}</div>}
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </DataTable>
                <Pagination
                  page={data.page}
                  pageSize={data.pageSize}
                  total={data.total}
                  onPage={(p) => {
                    update({ page: String(p) });
                  }}
                />
              </div>
            )
          }
        </QueryState>
      )}
    </div>
  );
}
