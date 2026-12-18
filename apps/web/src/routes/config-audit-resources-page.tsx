import { CheckCircle2 } from 'lucide-react';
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
import { ConfigAuditFilterBar } from '@/features/config-audit/config-audit-filter-bar';
import { ConfigAuditNotice } from '@/features/config-audit/config-audit-notice';
import { useConfigAuditResources } from '@/features/config-audit/queries';
import { CONFIG_AUDIT_SEVERITIES } from '@/features/config-audit/severity';
import { useConfigAuditParams } from '@/features/config-audit/use-config-audit-params';
import { toQueryString } from '@/lib/api';
import { formatDateTime, formatNumber, formatRelative, namespaceLabel } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';
import { cn } from '@/lib/utils';

const STATES = [
  { value: undefined, label: 'All' },
  { value: 'true', label: 'With failed checks' },
  { value: 'false', label: 'All checks passed' },
] as const;

export function ConfigAuditResourcesPage() {
  const { params, update } = useConfigAuditParams();
  const query = useConfigAuditResources(params);
  const sort = params.sort ?? '-severity';
  const onSort = (s: string) => {
    update({ sort: s });
  };
  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Resources</h1>
        <p className="text-sm text-muted-foreground">
          Kubernetes resources audited by the Trivy Operator: workloads, roles, services, and more.
          The newest audit of each resource.
        </p>
      </div>
      <ConfigAuditNotice />
      <ConfigAuditFilterBar
        searchPlaceholder="Resource name, kind, or namespace"
        checkFilters={false}
      />
      <div className="flex flex-wrap gap-2" role="group" aria-label="Result">
        {STATES.map((state) => {
          const pressed = params.failing === state.value;
          return (
            <button
              key={state.label}
              type="button"
              aria-pressed={pressed}
              onClick={() => {
                update({ failing: state.value });
              }}
              className={cn(
                'inline-flex h-8 items-center rounded-full border px-3 text-xs',
                pressed ? 'border-foreground bg-accent font-medium' : 'text-muted-foreground',
              )}
            >
              {state.label}
            </button>
          );
        })}
      </div>
      <QueryState query={query} label="resources">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No audited resources match these filters.</EmptyState>
          ) : (
            <div className="flex flex-col gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <SortableTh field="resourceName" sort={sort} onSort={onSort}>
                      Resource
                    </SortableTh>
                    <SortableTh field="resourceKind" sort={sort} onSort={onSort}>
                      Kind
                    </SortableTh>
                    <SortableTh field="namespace" sort={sort} onSort={onSort}>
                      Namespace
                    </SortableTh>
                    {CONFIG_AUDIT_SEVERITIES.map((severity) => (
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
                      field="failedChecks"
                      sort={sort}
                      defaultDescending
                      onSort={onSort}
                      align="right"
                    >
                      Failed
                    </SortableTh>
                    <SortableTh field="scannedAt" sort={sort} defaultDescending onSort={onSort}>
                      Last audit
                    </SortableTh>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((resource) => (
                    <tr key={resource.id} className={rowClass}>
                      <Td className="min-w-56 whitespace-normal">
                        {resource.failedChecks > 0 ? (
                          <Link
                            to={`/config-audit/findings${toQueryString({ resourceId: resource.id })}`}
                            className="font-medium break-all hover:underline"
                          >
                            {resource.resourceName}
                          </Link>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 break-all">
                            <CheckCircle2
                              className="size-3.5 shrink-0 text-emerald-600"
                              aria-hidden
                            />
                            {resource.resourceName}
                          </span>
                        )}
                        <div className="text-xs text-muted-foreground">{resource.clusterName}</div>
                      </Td>
                      <Td className="text-xs">{resource.resourceKind}</Td>
                      <Td className="text-xs">{namespaceLabel(resource.namespace)}</Td>
                      {CONFIG_AUDIT_SEVERITIES.map((severity) => (
                        <Td key={severity} className="text-right tabular-nums">
                          {resource.bySeverity[severity] === 0 ? (
                            <span className="text-muted-foreground">0</span>
                          ) : (
                            formatNumber(resource.bySeverity[severity])
                          )}
                        </Td>
                      ))}
                      <Td className="text-right font-medium tabular-nums">
                        {formatNumber(resource.failedChecks)}
                        {resource.passedChecks > 0 && (
                          <div className="text-xs font-normal text-muted-foreground">
                            {formatNumber(resource.passedChecks)} passed
                          </div>
                        )}
                      </Td>
                      <Td className="text-xs text-muted-foreground">
                        <span title={formatDateTime(resource.scannedAt)}>
                          {formatRelative(resource.scannedAt)}
                        </span>
                        {resource.scanner && <div>{resource.scanner}</div>}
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
