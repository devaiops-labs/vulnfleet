import { CircleAlert, CircleCheck, LoaderCircle } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { formatDateTime } from '@/lib/format';
import { useReadiness } from './use-readiness';

export function SystemStatusCard() {
  const { data, isPending, isError } = useReadiness();

  return (
    <Card aria-labelledby="system-status-title">
      <CardHeader>
        <CardTitle id="system-status-title">System status</CardTitle>
        <CardDescription>Readiness of the API and its database.</CardDescription>
      </CardHeader>
      <CardContent>
        {isPending ? (
          <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
            <LoaderCircle className="size-4 animate-spin" aria-hidden /> Checking status…
          </p>
        ) : isError ? (
          <p className="flex items-center gap-2 text-sm text-destructive" role="alert">
            <CircleAlert className="size-4" aria-hidden /> The API could not be reached.
          </p>
        ) : (
          <div className="flex flex-col gap-2 text-sm">
            <div className="flex items-center gap-2">
              {data.status === 'up' ? (
                <Badge variant="success" data-testid="readiness">
                  <CircleCheck aria-hidden /> Ready
                </Badge>
              ) : (
                <Badge variant="destructive" data-testid="readiness">
                  <CircleAlert aria-hidden /> Not ready
                </Badge>
              )}
              <span className="text-muted-foreground">Version {data.version}</span>
            </div>
            <ul className="text-muted-foreground">
              {Object.entries(data.checks).map(([name, check]) => (
                <li key={name}>
                  {name}: {check.status === 'up' ? 'up' : `down (${check.error ?? 'unknown'})`}
                </li>
              ))}
            </ul>
            <p className="text-xs text-muted-foreground">
              Checked at <time dateTime={data.timestamp}>{formatDateTime(data.timestamp)}</time>
            </p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
