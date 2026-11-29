import { Badge } from '@/components/ui/badge';

const LABELS = {
  RUNNING: { text: 'Running', variant: 'outline' },
  SUCCESS: { text: 'Succeeded', variant: 'success' },
  PARTIAL: { text: 'Partial', variant: 'outline' },
  FAILED: { text: 'Failed', variant: 'destructive' },
} as const;

/** Outcome of a sync run, as text (never color alone). */
export function SyncStatusBadge({ status }: { status: keyof typeof LABELS | null }) {
  if (!status) return <span className="text-muted-foreground">Not synced yet</span>;
  const { text, variant } = LABELS[status];
  return <Badge variant={variant}>{text}</Badge>;
}
