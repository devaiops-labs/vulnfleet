import { Link } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { FixedVersion, ValueList } from '@/components/dashboard/package';
import { TotalsStrip } from '@/components/dashboard/totals-strip';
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
import { FilterBar } from '@/features/dashboard/filter-bar';
import { useVulnerabilities, useVulnerabilityTotals } from '@/features/dashboard/queries';
import { useListParams } from '@/features/dashboard/use-list-params';
import { formatDate, formatNumber } from '@/lib/format';

export function VulnerabilitiesPage() {
  const { params, update } = useListParams();
  const query = useVulnerabilities(params);
  const totals = useVulnerabilityTotals(params);
  const sort = params.sort ?? '-severity';
  const onSort = (s: string) => {
    update({ sort: s });
  };
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Vulnerabilities</h1>
        <p className="text-sm text-muted-foreground">
          Each vulnerability once, with how widely it occurs.
        </p>
      </div>
      <FilterBar searchPlaceholder="CVE id, title, or package" />
      <TotalsStrip
        label="vulnerabilities"
        testId="vulnerability-totals"
        pending={totals.isPending}
        stale={totals.isPlaceholderData}
        error={totals.isError}
        figures={[
          {
            label: 'Unique vulnerabilities',
            value: totals.data?.uniqueVulnerabilities ?? 0,
            primary: true,
          },
          {
            label: 'Fix available',
            value: totals.data?.fixable ?? 0,
            hint: 'Fixed in at least one occurrence',
          },
          {
            label: 'Occurrences',
            value: totals.data?.occurrences ?? 0,
            hint: 'In packages of workloads',
          },
        ]}
        {...(totals.data ? { bySeverity: totals.data.bySeverity } : {})}
        severityNote="unique, most severe rating"
      />
      <QueryState query={query} label="vulnerabilities">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No vulnerabilities match these filters.</EmptyState>
          ) : (
            <div className="flex flex-col gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <SortableTh field="id" sort={sort} onSort={onSort}>
                      Vulnerability
                    </SortableTh>
                    <SortableTh field="severity" sort={sort} defaultDescending onSort={onSort}>
                      Severity
                    </SortableTh>
                    <SortableTh
                      field="score"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Score
                    </SortableTh>
                    <Th>Packages</Th>
                    <Th>Installed</Th>
                    <Th>Fixed in</Th>
                    <Th>Published</Th>
                    <SortableTh
                      field="occurrences"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Occurrences
                    </SortableTh>
                    <SortableTh
                      field="clusters"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Clusters
                    </SortableTh>
                    <SortableTh
                      field="images"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Images
                    </SortableTh>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((v) => (
                    <tr key={v.id} className={rowClass}>
                      <Td>
                        <Link
                          to={`/vulnerabilities/${encodeURIComponent(v.id)}`}
                          className="font-medium hover:underline"
                        >
                          {v.id}
                        </Link>
                        {v.title && (
                          <div
                            className="max-w-xs truncate text-xs text-muted-foreground xl:max-w-sm 2xl:max-w-lg"
                            title={v.title}
                          >
                            {v.title}
                          </div>
                        )}
                      </Td>
                      <Td>
                        <SeverityBadge severity={v.severity} />
                      </Td>
                      <Td className="text-right tabular-nums">
                        {v.score === null ? '–' : v.score.toFixed(1)}
                      </Td>
                      <Td>
                        <ValueList
                          values={v.packages}
                          total={v.packageCount}
                          empty="Unknown package"
                        />
                      </Td>
                      <Td>
                        <ValueList values={v.installedVersions} empty="—" />
                      </Td>
                      <Td>
                        {v.fixedVersions.length === 0 ? (
                          <FixedVersion version={null} />
                        ) : (
                          <div className="flex flex-col gap-0.5">
                            {v.fixedVersions.map((version) => (
                              <FixedVersion key={version} version={version} />
                            ))}
                          </div>
                        )}
                      </Td>
                      <Td className="text-xs text-muted-foreground">
                        {v.publishedAt ? formatDate(v.publishedAt) : '—'}
                      </Td>
                      <Td className="text-right tabular-nums">{formatNumber(v.occurrences)}</Td>
                      <Td className="text-right tabular-nums">{formatNumber(v.clusters)}</Td>
                      <Td className="text-right tabular-nums">{formatNumber(v.images)}</Td>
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
    </div>
  );
}
