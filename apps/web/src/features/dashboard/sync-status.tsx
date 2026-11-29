import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import type { ClusterSummary } from '@vulnfleet/shared';
import { Badge } from '@/components/ui/badge';
import { formatDateTime, formatRelative } from '@/lib/format';

/** Freshness of a cluster's data, with icon and text (never color alone). */
export function SyncStatus({ cluster }: { cluster: ClusterSummary }) {
  const last = cluster.lastSuccessfulSyncAt;
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      {cluster.stale ? (
        <Badge variant="destructive">
          <AlertTriangle aria-hidden />
          Stale
        </Badge>
      ) : (
        <Badge variant="success">
          <CheckCircle2 aria-hidden />
          Fresh
        </Badge>
      )}
      <span
        className="text-xs text-muted-foreground"
        title={last ? formatDateTime(last) : undefined}
      >
        {last ? `Synced ${formatRelative(last)}` : 'Never synced'}
        {cluster.lastSyncStatus === 'FAILED' && ' · last sync failed'}
        {cluster.lastSyncStatus === 'PARTIAL' && ' · last sync partial'}
      </span>
    </span>
  );
}
