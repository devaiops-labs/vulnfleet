import type { Overview } from '@vulnfleet/shared';
import { Link } from 'react-router';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityBar } from '@/components/dashboard/severity';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { toQueryString } from '@/lib/api';
import { formatNumber, namespaceLabel } from '@/lib/format';
import { useTopImages } from './queries';

/** Ranked by severity: most criticals first, then highs, and so on. */
export function TopNamespaces({ namespaces }: { namespaces: Overview['topNamespaces'] }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Most affected namespaces</CardTitle>
      </CardHeader>
      <CardContent>
        {namespaces.length === 0 ? (
          <EmptyState>No vulnerabilities found.</EmptyState>
        ) : (
          <ol className="flex flex-col gap-4">
            {namespaces.map((n) => (
              <li key={`${n.clusterId}/${n.namespace}`} className="flex flex-col gap-1.5">
                <div className="flex items-baseline justify-between gap-2 text-sm">
                  <Link
                    className="font-medium hover:underline"
                    to={`/findings${toQueryString({ clusterId: n.clusterId, namespace: n.namespace })}`}
                  >
                    {namespaceLabel(n.namespace)}{' '}
                    <span className="font-normal text-muted-foreground">{`· ${n.clusterName}`}</span>
                  </Link>
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {formatNumber(n.occurrences)} occurrences
                  </span>
                </div>
                <SeverityBar counts={n.bySeverity} showLegend={false} />
              </li>
            ))}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}

export function TopImages({ clusterId }: { clusterId?: string }) {
  const query = useTopImages(5, clusterId);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Most affected images</CardTitle>
      </CardHeader>
      <CardContent>
        <QueryState query={query} label="images">
          {(data) =>
            data.items.length === 0 ? (
              <EmptyState>No images found.</EmptyState>
            ) : (
              <ol className="flex flex-col gap-4">
                {data.items.map((image) => (
                  <li key={image.id} className="flex flex-col gap-1.5">
                    <div className="flex items-baseline justify-between gap-2 text-sm">
                      <Link
                        className="truncate font-mono text-xs hover:underline"
                        title={image.reference}
                        to={`/findings${toQueryString({ imageId: image.id, clusterId })}`}
                      >
                        {image.reference}
                      </Link>
                      <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
                        {formatNumber(image.totals.occurrences)} occurrences
                      </span>
                    </div>
                    <SeverityBar counts={image.totals.bySeverity} showLegend={false} />
                  </li>
                ))}
              </ol>
            )
          }
        </QueryState>
      </CardContent>
    </Card>
  );
}
