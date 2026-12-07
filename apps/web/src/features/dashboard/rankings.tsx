import type { Overview, SeverityCounts } from '@vulnfleet/shared';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { Panel } from '@/components/dashboard/panel';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { formatShare } from '@/components/dashboard/severity';
import { useCountedSeverities } from '@/features/settings/queries';
import { toQueryString } from '@/lib/api';
import { formatNumber, namespaceLabel } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';
import { useTopImages } from './queries';

interface Entry {
  key: string;
  name: ReactNode;
  title: string;
  href: string;
  occurrences: number;
  bySeverity: SeverityCounts;
}

/**
 * A ranking as a leaderboard: position, name, a bar scaled to the leader (split by
 * severity), occurrences, and the share of the total in view.
 */
function Leaderboard({
  entries,
  total,
  label,
}: {
  entries: readonly Entry[];
  total: number;
  label: string;
}) {
  const counted = useCountedSeverities();
  const leader = Math.max(1, ...entries.map((entry) => entry.occurrences));
  return (
    <table className="w-full table-fixed text-sm" aria-label={label}>
      <thead>
        <tr className="border-b text-[11px] tracking-[0.06em] text-muted-foreground uppercase">
          <th scope="col" className="w-10 py-2 pl-4 text-left font-medium">
            #
          </th>
          <th scope="col" className="py-2 text-left font-medium">
            Name
          </th>
          <th scope="col" className="w-24 py-2 text-right font-medium">
            Occurrences
          </th>
          <th scope="col" className="w-20 py-2 pr-4 text-right font-medium">
            Share
          </th>
        </tr>
      </thead>
      <tbody>
        {entries.map((entry, index) => (
          <tr key={entry.key} className="border-b last:border-b-0 hover:bg-muted/40">
            <td className="py-2.5 pl-4 align-top text-xs text-muted-foreground tabular-nums">
              {String(index + 1).padStart(2, '0')}
            </td>
            <td className="min-w-0 py-2.5 pr-3">
              <Link to={entry.href} title={entry.title} className="block truncate hover:underline">
                {entry.name}
              </Link>
              <div
                role="img"
                aria-label={counted
                  .map((s) => `${SEVERITY_LABEL[s]} ${formatNumber(entry.bySeverity[s])}`)
                  .join(', ')}
                className="mt-1.5 flex h-1.5 gap-[2px]"
                style={{ width: `${(entry.occurrences / leader) * 100}%` }}
              >
                {counted
                  .filter((s) => entry.bySeverity[s] > 0)
                  .map((s) => (
                    <span
                      key={s}
                      data-severity-mark
                      className="h-full rounded-full"
                      title={`${SEVERITY_LABEL[s]}: ${formatNumber(entry.bySeverity[s])}`}
                      style={{
                        width: `${(entry.bySeverity[s] / Math.max(1, entry.occurrences)) * 100}%`,
                        minWidth: '3px',
                        backgroundColor: SEVERITY_COLOR[s],
                      }}
                    />
                  ))}
              </div>
            </td>
            <td className="py-2.5 text-right align-top font-medium tabular-nums">
              {formatNumber(entry.occurrences)}
            </td>
            <td className="py-2.5 pr-4 text-right align-top text-muted-foreground tabular-nums">
              {formatShare(entry.occurrences, total)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Ranked by severity: most criticals first, then highs, and so on. */
export function TopNamespaces({
  namespaces,
  total,
}: {
  namespaces: Overview['topNamespaces'];
  total: number;
}) {
  return (
    <Panel title="Most affected namespaces" meta="Ranked by severity" bodyClassName="p-0">
      {namespaces.length === 0 ? (
        <EmptyState>No vulnerabilities found.</EmptyState>
      ) : (
        <Leaderboard
          label="Most affected namespaces"
          total={total}
          entries={namespaces.map((n) => ({
            key: `${n.clusterId}/${n.namespace}`,
            title: `${namespaceLabel(n.namespace)} · ${n.clusterName}`,
            href: `/findings${toQueryString({ clusterId: n.clusterId, namespace: n.namespace })}`,
            name: (
              <>
                <span className="font-medium">{namespaceLabel(n.namespace)}</span>{' '}
                <span className="text-muted-foreground">· {n.clusterName}</span>
              </>
            ),
            occurrences: n.occurrences,
            bySeverity: n.bySeverity,
          }))}
        />
      )}
    </Panel>
  );
}

export function TopImages({ clusterId, total }: { clusterId?: string; total: number }) {
  const query = useTopImages(5, clusterId);
  return (
    <Panel title="Most affected images" meta="Ranked by severity" bodyClassName="p-0">
      <QueryState query={query} label="images">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No images found.</EmptyState>
          ) : (
            <Leaderboard
              label="Most affected images"
              total={total}
              entries={data.items.map((image) => ({
                key: image.id,
                title: image.reference,
                href: `/findings${toQueryString({ imageId: image.id, clusterId })}`,
                name: <span className="font-mono text-xs">{image.reference}</span>,
                occurrences: image.totals.occurrences,
                bySeverity: image.totals.bySeverity,
              }))}
            />
          )
        }
      </QueryState>
    </Panel>
  );
}
