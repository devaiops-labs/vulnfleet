import { Download } from 'lucide-react';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { ComponentsTable } from '@/features/sbom/components-table';
import { componentQuery, useSbomComponents } from '@/features/sbom/queries';
import { SbomFilterBar } from '@/features/sbom/sbom-filter-bar';
import { SbomNotice } from '@/features/sbom/sbom-notice';
import { useSbomParams } from '@/features/sbom/use-sbom-params';

export function SbomComponentsPage() {
  const { params, update } = useSbomParams();
  const query = useSbomComponents(params);
  const sort = params.sort ?? 'name';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Components</h1>
          <p className="text-sm text-muted-foreground">
            Each row is one component version in one image. Search to find where a library runs.
          </p>
        </div>
        <a
          className="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm"
          href={`/api/v1/sbom/components/export.csv${componentQuery(params)}`}
        >
          <Download className="size-4" aria-hidden />
          Export CSV
        </a>
      </div>
      <SbomNotice />
      <SbomFilterBar searchPlaceholder="Component name, group, or purl" />
      <QueryState query={query} label="components">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No components match these filters.</EmptyState>
          ) : (
            <ComponentsTable
              data={data}
              sort={sort}
              onSort={(s) => {
                update({ sort: s });
              }}
              onPage={(p) => {
                update({ page: String(p) });
              }}
              location={{ clusterId: params.clusterId, namespace: params.namespace }}
            />
          )
        }
      </QueryState>
    </div>
  );
}
