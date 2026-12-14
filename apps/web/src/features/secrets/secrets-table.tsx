import type { Paginated, SecretFindingDto } from '@vulnfleet/shared';
import { EyeOff } from 'lucide-react';
import { Link } from 'react-router';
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
import { formatDateTime, formatRelative, namespaceLabel } from '@/lib/format';

/** The matching line as the collector stored it: always masked, never the secret itself. */
export function MaskedMatch({ match }: { match: string }) {
  return (
    <span className="inline-flex max-w-md items-start gap-1.5" title="Secret value masked">
      <EyeOff className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" aria-hidden />
      <code className="font-mono text-[11px] break-all text-muted-foreground">{match}</code>
      <span className="sr-only">(value masked)</span>
    </span>
  );
}

/** One row per exposed secret: a rule that matched in one file of an image of a workload. */
export function SecretsTable({
  data,
  sort,
  onSort,
  onPage,
  showImage = true,
}: {
  data: Paginated<SecretFindingDto>;
  sort: string;
  onSort: (sort: string) => void;
  onPage: (page: number) => void;
  showImage?: boolean;
}) {
  return (
    <div className="flex flex-col gap-3">
      <DataTable>
        <thead className={theadClass}>
          <tr>
            <SortableTh field="severity" sort={sort} defaultDescending onSort={onSort}>
              Severity
            </SortableTh>
            <SortableTh field="ruleId" sort={sort} onSort={onSort}>
              Rule
            </SortableTh>
            <SortableTh field="category" sort={sort} onSort={onSort}>
              Category
            </SortableTh>
            <SortableTh field="target" sort={sort} onSort={onSort}>
              File
            </SortableTh>
            <Th>Match (masked)</Th>
            <SortableTh field="resourceName" sort={sort} onSort={onSort}>
              Workload
            </SortableTh>
            {showImage && (
              <SortableTh field="image" sort={sort} onSort={onSort}>
                Image
              </SortableTh>
            )}
          </tr>
        </thead>
        <tbody>
          {data.items.map((secret) => (
            <tr key={secret.id} className={rowClass}>
              <Td>
                <SeverityBadge severity={secret.severity} />
              </Td>
              <Td className="min-w-48 whitespace-normal">
                <div className="font-medium">{secret.title}</div>
                <div className="font-mono text-[11px] text-muted-foreground">{secret.ruleId}</div>
              </Td>
              <Td className="text-xs">{secret.category}</Td>
              <Td className="max-w-xs whitespace-normal">
                <span className="font-mono text-xs break-all">{secret.target || '—'}</span>
              </Td>
              <Td className="whitespace-normal">
                <MaskedMatch match={secret.match} />
              </Td>
              <Td>
                <div>{secret.resourceName}</div>
                <div className="text-xs text-muted-foreground">
                  {namespaceLabel(secret.namespace)} · {secret.clusterName}
                </div>
                <div
                  className="text-xs text-muted-foreground"
                  title={formatDateTime(secret.scannedAt)}
                >
                  Scanned {formatRelative(secret.scannedAt)}
                </div>
              </Td>
              {showImage && (
                <Td className="max-w-xs 2xl:max-w-md">
                  <Link
                    to={`/images/${secret.imageId}?tab=secrets`}
                    className="block truncate font-mono text-xs hover:underline"
                    title={secret.image}
                  >
                    {secret.image}
                  </Link>
                </Td>
              )}
            </tr>
          ))}
        </tbody>
      </DataTable>
      <Pagination page={data.page} pageSize={data.pageSize} total={data.total} onPage={onPage} />
    </div>
  );
}
