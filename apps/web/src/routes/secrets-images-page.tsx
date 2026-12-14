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
import { useSecretImages } from '@/features/secrets/queries';
import { SecretFilterBar } from '@/features/secrets/secret-filter-bar';
import { SecretNotice } from '@/features/secrets/secret-notice';
import { SECRET_SEVERITIES } from '@/features/secrets/severity';
import { useSecretParams } from '@/features/secrets/use-secret-params';
import { formatDateTime, formatNumber, formatRelative } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';

export function SecretsImagesPage() {
  const { params, update } = useSecretParams();
  const query = useSecretImages(params);
  const sort = params.sort ?? '-severity';
  const onSort = (s: string) => {
    update({ sort: s });
  };
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Images</h1>
        <p className="text-sm text-muted-foreground">
          Images with exposed secrets, stored once however many workloads run them.
        </p>
      </div>
      <SecretNotice />
      <SecretFilterBar
        searchPlaceholder="Registry, repository, tag, digest, or workload"
        secretFilters={false}
      />
      <QueryState query={query} label="images">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No images with exposed secrets match these filters.</EmptyState>
          ) : (
            <div className="flex flex-col gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <SortableTh field="reference" sort={sort} onSort={onSort}>
                      Image
                    </SortableTh>
                    {SECRET_SEVERITIES.map((severity) => (
                      <Th key={severity} className="text-right">
                        <span className="inline-flex items-center justify-end gap-1.5">
                          <span
                            data-severity-mark
                            aria-hidden
                            className="size-2 rounded-sm"
                            style={{ backgroundColor: SEVERITY_COLOR[severity] }}
                          />
                          {SEVERITY_LABEL[severity]}
                        </span>
                      </Th>
                    ))}
                    <SortableTh
                      field="secrets"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Secrets
                    </SortableTh>
                    <Th className="text-right">Rules</Th>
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
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((image) => (
                    <tr key={image.id} className={rowClass}>
                      <Td className="min-w-64 whitespace-normal">
                        <Link
                          to={`/images/${image.id}?tab=secrets`}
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
                      {SECRET_SEVERITIES.map((severity) => (
                        <Td key={severity} className="text-right tabular-nums">
                          {image.bySeverity[severity] === 0 ? (
                            <span className="text-muted-foreground">0</span>
                          ) : (
                            formatNumber(image.bySeverity[severity])
                          )}
                        </Td>
                      ))}
                      <Td className="text-right font-medium tabular-nums">
                        {formatNumber(image.secrets)}
                      </Td>
                      <Td className="text-right tabular-nums">{formatNumber(image.rules)}</Td>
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
