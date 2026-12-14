import { Download } from 'lucide-react';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { TotalsStrip } from '@/components/dashboard/totals-strip';
import { secretQuery, useSecretFindings, useSecretTotals } from '@/features/secrets/queries';
import { SecretFilterBar } from '@/features/secrets/secret-filter-bar';
import { SecretNotice } from '@/features/secrets/secret-notice';
import { SecretsTable } from '@/features/secrets/secrets-table';
import { secretSeverities } from '@/features/secrets/severity';
import { useSecretParams } from '@/features/secrets/use-secret-params';

export function SecretsFindingsPage() {
  const { params, update } = useSecretParams();
  const query = useSecretFindings(params);
  const totals = useSecretTotals(params);
  const sort = params.sort ?? '-severity';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Exposed secrets</h1>
          <p className="text-sm text-muted-foreground">
            Each row is one secret a rule found in one file of an image of a workload. Values are
            masked: rotate the credential and remove it from the image.
          </p>
        </div>
        <a
          className="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm"
          href={`/api/v1/secrets/findings/export.csv${secretQuery(params)}`}
        >
          <Download className="size-4" aria-hidden />
          Export CSV
        </a>
      </div>
      <SecretNotice />
      <SecretFilterBar searchPlaceholder="Rule, category, file, workload, or image" />
      {params.imageId && (
        <p className="text-sm text-muted-foreground">
          Showing the exposed secrets of one image.{' '}
          <button
            type="button"
            className="underline-offset-2 hover:underline"
            onClick={() => {
              update({ imageId: undefined });
            }}
          >
            Show every image
          </button>
        </p>
      )}
      <TotalsStrip
        label="exposed secrets"
        testId="secret-totals"
        pending={totals.isPending}
        stale={totals.isPlaceholderData}
        error={totals.isError}
        bySeverity={totals.data?.bySeverity}
        severities={secretSeverities(totals.data?.bySeverity)}
        figures={[
          { label: 'Exposed secrets', value: totals.data?.secrets ?? 0, primary: true },
          { label: 'Rules', value: totals.data?.rules ?? 0 },
          { label: 'Images', value: totals.data?.images ?? 0 },
          { label: 'Workloads', value: totals.data?.workloads ?? 0 },
        ]}
      />
      <QueryState query={query} label="exposed secrets">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No exposed secrets match these filters.</EmptyState>
          ) : (
            <SecretsTable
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
