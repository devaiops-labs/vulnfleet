import type { ConfigAuditFindingDto, Paginated } from '@vulnfleet/shared';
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
import { toQueryString } from '@/lib/api';
import { formatDateTime, formatRelative, namespaceLabel } from '@/lib/format';

/** The messages of a check, one per line, as plain text. */
function Messages({ text }: { text: string }) {
  const lines = text.split('\n').filter(Boolean);
  if (lines.length === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <ul className="flex flex-col gap-1">
      {lines.map((line, index) => (
        <li key={index} className="text-xs break-words">
          {line}
        </li>
      ))}
    </ul>
  );
}

/** One row per failed check: a configuration check that failed on one Kubernetes resource. */
export function ConfigAuditTable({
  data,
  sort,
  onSort,
  onPage,
}: {
  data: Paginated<ConfigAuditFindingDto>;
  sort: string;
  onSort: (sort: string) => void;
  onPage: (page: number) => void;
}) {
  return (
    <div className="flex flex-col gap-3">
      <DataTable>
        <thead className={theadClass}>
          <tr>
            <SortableTh field="severity" sort={sort} defaultDescending onSort={onSort}>
              Severity
            </SortableTh>
            <SortableTh field="checkId" sort={sort} onSort={onSort}>
              Check
            </SortableTh>
            <SortableTh field="resourceName" sort={sort} onSort={onSort}>
              Resource
            </SortableTh>
            <Th>Finding</Th>
            <Th>Remediation</Th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((check) => (
            <tr key={check.id} className={rowClass}>
              <Td>
                <SeverityBadge severity={check.severity} />
              </Td>
              <Td className="min-w-48 whitespace-normal">
                <div className="font-medium" title={check.description || undefined}>
                  {check.title}
                </div>
                <div className="font-mono text-[11px] text-muted-foreground">
                  {check.checkId} · {check.category}
                </div>
              </Td>
              <Td className="min-w-48 whitespace-normal">
                <Link
                  to={`/config-audit/findings${toQueryString({ resourceId: check.resourceId })}`}
                  className="hover:underline"
                >
                  {check.resourceName}
                </Link>
                <div className="text-xs text-muted-foreground">
                  {check.resourceKind} · {namespaceLabel(check.namespace)} · {check.clusterName}
                </div>
                <div
                  className="text-xs text-muted-foreground"
                  title={formatDateTime(check.scannedAt)}
                >
                  Audited {formatRelative(check.scannedAt)}
                </div>
              </Td>
              <Td className="max-w-md min-w-64 whitespace-normal">
                <Messages text={check.messages || check.description} />
              </Td>
              <Td className="max-w-sm min-w-48 text-xs whitespace-normal">
                {check.remediation || <span className="text-muted-foreground">—</span>}
              </Td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      <Pagination page={data.page} pageSize={data.pageSize} total={data.total} onPage={onPage} />
    </div>
  );
}
