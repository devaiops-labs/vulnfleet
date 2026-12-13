import { Download } from 'lucide-react';
import { Link } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import {
  DataTable,
  Pagination,
  rowClass,
  SortableTh,
  Td,
  Th,
  theadClass,
} from '@/components/dashboard/table';
import { shortDigest } from '@/features/dashboard/finding-context';
import { cycloneDxHref, useSbomImages } from '@/features/sbom/queries';
import { SbomFilterBar } from '@/features/sbom/sbom-filter-bar';
import { SbomNotice } from '@/features/sbom/sbom-notice';
import { useSbomParams } from '@/features/sbom/use-sbom-params';
import { formatBytes } from '@/features/sbom/format';
import { formatDateTime, formatNumber, formatRelative } from '@/lib/format';

export function SbomImagesPage() {
  const { params, update } = useSbomParams();
  const query = useSbomImages(params);
  const sort = params.sort ?? '-components';
  const onSort = (s: string) => {
    update({ sort: s });
  };
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Images</h1>
        <p className="text-sm text-muted-foreground">
          The SBOM of each image, stored once however many workloads run it.
        </p>
      </div>
      <SbomNotice />
      <SbomFilterBar
        searchPlaceholder="Registry, repository, tag, digest, or workload"
        componentFilters={false}
      />
      <QueryState query={query} label="images">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No images with an SBOM match these filters.</EmptyState>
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
                      field="components"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Components
                    </SortableTh>
                    <Th className="text-right">Licenses</Th>
                    <SortableTh
                      field="workloads"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Workloads
                    </SortableTh>
                    <SortableTh field="scannedAt" sort={sort} defaultDescending onSort={onSort}>
                      Last scan
                    </SortableTh>
                    <Th className="text-right">CycloneDX</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((image) => (
                    <tr key={image.id} className={rowClass}>
                      <Td className="min-w-64 whitespace-normal">
                        <Link
                          to={`/images/${image.id}?tab=sbom`}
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
                      </Td>
                      <Td className="text-right tabular-nums">{formatNumber(image.components)}</Td>
                      <Td className="text-right tabular-nums">{formatNumber(image.licenses)}</Td>
                      <Td className="text-right tabular-nums">
                        {formatNumber(image.workloads)}
                        {image.clusters > 1 && (
                          <div className="text-xs text-muted-foreground">
                            {formatNumber(image.clusters)} clusters
                          </div>
                        )}
                      </Td>
                      <Td className="text-xs text-muted-foreground">
                        <span title={formatDateTime(image.scannedAt)}>
                          {formatRelative(image.scannedAt)}
                        </span>
                        {image.scanner && <div>{image.scanner}</div>}
                      </Td>
                      <Td className="text-right">
                        <a
                          href={cycloneDxHref(image.id)}
                          className="inline-flex items-center gap-1 text-xs hover:underline"
                          aria-label={`Download the CycloneDX SBOM of ${image.reference}`}
                        >
                          <Download className="size-3.5" aria-hidden />
                          {formatBytes(image.bomBytes)}
                        </a>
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
