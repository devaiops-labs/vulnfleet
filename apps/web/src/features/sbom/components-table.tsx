import type { Paginated, SbomComponentDto } from '@vulnfleet/shared';
import { Link } from 'react-router';
import { EcosystemTag } from '@/components/dashboard/package';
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
import { formatNumber } from '@/lib/format';

/** Name as the findings report it: "group:name" for maven, "@scope/name" for npm. */
export function componentLabel(component: Pick<SbomComponentDto, 'name' | 'group' | 'ecosystem'>) {
  if (!component.group) return component.name;
  return component.ecosystem === 'npm'
    ? `${component.group}/${component.name}`
    : `${component.group}:${component.name}`;
}

/** Findings of this package in this image (the "CVE?" column links there). */
export function findingsHref(
  component: SbomComponentDto,
  location: Record<string, string | undefined>,
) {
  return `/findings${toQueryString({ imageId: component.imageId, q: component.name, ...location })}`;
}

export function LicenseList({ licenses }: { licenses: readonly string[] }) {
  if (licenses.length === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {licenses.map((license) => (
        <span
          key={license}
          className="max-w-56 truncate rounded border px-1.5 py-px text-[11px]"
          title={license}
        >
          {license}
        </span>
      ))}
    </div>
  );
}

/** One row per component, version, and image. */
export function ComponentsTable({
  data,
  sort,
  onSort,
  onPage,
  showImage = true,
  location = {},
}: {
  data: Paginated<SbomComponentDto>;
  sort: string;
  onSort: (sort: string) => void;
  onPage: (page: number) => void;
  showImage?: boolean;
  location?: Record<string, string | undefined>;
}) {
  return (
    <div className="flex flex-col gap-3">
      <DataTable>
        <thead className={theadClass}>
          <tr>
            <SortableTh field="name" sort={sort} onSort={onSort}>
              Component
            </SortableTh>
            <SortableTh field="version" sort={sort} onSort={onSort}>
              Version
            </SortableTh>
            <SortableTh field="type" sort={sort} onSort={onSort}>
              Type
            </SortableTh>
            <Th>Licenses</Th>
            {showImage && (
              <SortableTh field="image" sort={sort} onSort={onSort}>
                Image
              </SortableTh>
            )}
            {showImage && <Th className="text-right">Workloads</Th>}
            <Th className="text-right">CVE?</Th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((component) => (
            <tr key={component.id} className={rowClass}>
              <Td className="min-w-56 whitespace-normal">
                <div className="flex items-center gap-1.5">
                  <span className="font-mono text-xs break-all">{componentLabel(component)}</span>
                  <EcosystemTag ecosystem={component.ecosystem || null} />
                </div>
                {component.purl && (
                  <div
                    className="max-w-md truncate font-mono text-[11px] text-muted-foreground"
                    title={component.purl}
                  >
                    {component.purl}
                  </div>
                )}
              </Td>
              <Td className="font-mono text-xs">{component.version || '—'}</Td>
              <Td className="text-xs">{component.type}</Td>
              <Td className="text-xs">
                <LicenseList licenses={component.licenses} />
              </Td>
              {showImage && (
                <Td className="max-w-xs 2xl:max-w-md">
                  <Link
                    to={`/images/${component.imageId}?tab=sbom`}
                    className="block truncate font-mono text-xs hover:underline"
                    title={component.image}
                  >
                    {component.image}
                  </Link>
                </Td>
              )}
              {showImage && (
                <Td className="text-right tabular-nums">
                  {formatNumber(component.workloads)}
                  {component.clusters > 1 && (
                    <div className="text-xs text-muted-foreground">
                      {formatNumber(component.clusters)} clusters
                    </div>
                  )}
                </Td>
              )}
              <Td className="text-right">
                {component.vulnerabilities > 0 ? (
                  <Link
                    to={findingsHref(component, location)}
                    className="inline-flex items-center gap-1 rounded-full bg-destructive/10 px-2 py-0.5 text-xs font-medium text-destructive hover:underline"
                    title="Open the findings of this package in this image"
                  >
                    Yes · {formatNumber(component.vulnerabilities)}
                  </Link>
                ) : (
                  <span className="text-xs text-muted-foreground">No</span>
                )}
              </Td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      <Pagination page={data.page} pageSize={data.pageSize} total={data.total} onPage={onPage} />
    </div>
  );
}
