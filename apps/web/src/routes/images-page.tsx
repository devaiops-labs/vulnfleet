import { Link } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityCells, SeverityHeaderCells } from '@/components/dashboard/severity';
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
import { shortDigest } from '@/features/dashboard/finding-context';
import { useImages } from '@/features/dashboard/queries';
import { useListParams } from '@/features/dashboard/use-list-params';
import { toQueryString } from '@/lib/api';
import { Badge } from '@/components/ui/badge';
import { formatDateTime, formatNumber, formatRelative } from '@/lib/format';

export function ImagesPage() {
  const { params, update } = useListParams();
  const query = useImages(params);
  const sort = params.sort ?? '-severity';
  const onSort = (s: string) => {
    update({ sort: s });
  };
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Images</h1>
        <p className="text-sm text-muted-foreground">
          Container images and the vulnerabilities they carry.
        </p>
      </div>
      <FilterBar searchPlaceholder="Registry, repository, tag, or workload" />
      <QueryState query={query} label="images">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No images match these filters.</EmptyState>
          ) : (
            <div className="flex flex-col gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <SortableTh field="reference" sort={sort} onSort={onSort}>
                      Image
                    </SortableTh>
                    <Th>OS</Th>
                    <SortableTh
                      field="workloads"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Workloads
                    </SortableTh>
                    <Th className="text-right">Clusters</Th>
                    <SeverityHeaderCells />
                    <SortableTh
                      field="occurrences"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Occurrences
                    </SortableTh>
                    <Th className="text-right">Unique</Th>
                    <Th className="text-right">Fixable</Th>
                    <Th>Last scan</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((image) => (
                    <tr key={image.id} className={rowClass}>
                      <Td className="min-w-64 whitespace-normal">
                        <Link
                          to={`/findings${toQueryString({ imageId: image.id, clusterId: params.clusterId, namespace: params.namespace })}`}
                          className="font-mono text-xs break-all hover:underline"
                        >
                          {image.reference}
                        </Link>
                        {image.digest && (
                          <div
                            className="font-mono text-xs text-muted-foreground"
                            title={image.digest}
                          >
                            {shortDigest(image.digest)}
                          </div>
                        )}
                      </Td>
                      <Td className="text-xs">
                        {image.os ?? <span className="text-muted-foreground">—</span>}
                        {image.osEosl && (
                          <Badge variant="destructive" className="ml-1.5">
                            End of life
                          </Badge>
                        )}
                      </Td>
                      <Td className="text-right tabular-nums">{formatNumber(image.workloads)}</Td>
                      <Td className="text-right tabular-nums">{formatNumber(image.clusters)}</Td>
                      <SeverityCells counts={image.totals.bySeverity} />
                      <Td className="text-right tabular-nums">
                        {formatNumber(image.totals.occurrences)}
                      </Td>
                      <Td className="text-right tabular-nums">
                        {formatNumber(image.totals.uniqueVulnerabilities)}
                      </Td>
                      <Td className="text-right tabular-nums">
                        {formatNumber(image.totals.fixable)}
                      </Td>
                      <Td className="text-xs text-muted-foreground">
                        {image.scannedAt && (
                          <span title={formatDateTime(image.scannedAt)}>
                            {formatRelative(image.scannedAt)}
                          </span>
                        )}
                        {image.scanner && <div>{image.scanner}</div>}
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
    </div>
  );
}
