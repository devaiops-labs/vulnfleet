import { Download } from 'lucide-react';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { TotalsStrip } from '@/components/dashboard/totals-strip';
import { ConfigAuditFilterBar } from '@/features/config-audit/config-audit-filter-bar';
import { ConfigAuditNotice } from '@/features/config-audit/config-audit-notice';
import { ConfigAuditTable } from '@/features/config-audit/config-audit-table';
import {
  configAuditQuery,
  useConfigAuditFindings,
  useConfigAuditResource,
  useConfigAuditTotals,
} from '@/features/config-audit/queries';
import { configAuditSeverities } from '@/features/config-audit/severity';
import { useConfigAuditParams } from '@/features/config-audit/use-config-audit-params';

export function ConfigAuditFindingsPage() {
  const { params, update } = useConfigAuditParams();
  const query = useConfigAuditFindings(params);
  const totals = useConfigAuditTotals(params);
  const resource = useConfigAuditResource(params.resourceId);
  const sort = params.sort ?? '-severity';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Misconfigurations</h1>
          <p className="text-sm text-muted-foreground">
            Each row is one configuration check that failed on one Kubernetes resource, with how to
            fix it.
          </p>
        </div>
        <a
          className="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm"
          href={`/api/v1/config-audit/findings/export.csv${configAuditQuery(params)}`}
        >
          <Download className="size-4" aria-hidden />
          Export CSV
        </a>
      </div>
      <ConfigAuditNotice />
      <ConfigAuditFilterBar searchPlaceholder="Check, title, message, or resource" />
      {params.resourceId && (
        <p className="text-sm text-muted-foreground">
          Showing the failed checks of{' '}
          <span className="font-medium text-foreground">
            {resource.data
              ? `${resource.data.resourceKind} ${resource.data.resourceName}`
              : 'one resource'}
          </span>
          .{' '}
          <button
            type="button"
            className="underline-offset-2 hover:underline"
            onClick={() => {
              update({ resourceId: undefined });
            }}
          >
            Show every resource
          </button>
        </p>
      )}
      <TotalsStrip
        label="failed checks"
        testId="config-audit-totals"
        pending={totals.isPending}
        stale={totals.isPlaceholderData}
        error={totals.isError}
        bySeverity={totals.data?.bySeverity}
        severities={configAuditSeverities(totals.data?.bySeverity)}
        figures={[
          { label: 'Failed checks', value: totals.data?.failedChecks ?? 0, primary: true },
          { label: 'Checks', value: totals.data?.checks ?? 0 },
          { label: 'Resources', value: totals.data?.resources ?? 0 },
        ]}
      />
      <QueryState query={query} label="failed checks">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No failed checks match these filters.</EmptyState>
          ) : (
            <ConfigAuditTable
              data={data}
              sort={sort}
              onSort={(s) => {
                update({ sort: s });
              }}
              onPage={(p) => {
                update({ page: String(p) });
              }}
            />
          )
        }
      </QueryState>
    </div>
  );
}
