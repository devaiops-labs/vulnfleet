import { Bug, Container, X } from 'lucide-react';
import { Link } from 'react-router';
import { SeverityBar } from '@/components/dashboard/severity';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ApiError } from '@/lib/api';
import { formatDateTime, formatNumber, formatRelative } from '@/lib/format';
import { useImage } from './queries';

/** "sha256:9a535ae7a428…" */
export function shortDigest(digest: string): string {
  const [algorithm, hex] = digest.split(':');
  return hex ? `${algorithm ?? ''}:${hex.slice(0, 12)}…` : digest;
}

/**
 * Says which image the findings are filtered to (the imageId in the URL), with its totals
 * in the caller's scope and a way to clear the filter. The API answers 404 for an image
 * that does not exist or that the caller cannot see; both read the same here.
 */
export function ImageContext({ imageId, onClear }: { imageId: string; onClear: () => void }) {
  const query = useImage(imageId);
  if (query.isPending) {
    return (
      <p role="status" className="text-sm text-muted-foreground">
        Loading the image…
      </p>
    );
  }
  if (query.isError) {
    const notFound = query.error instanceof ApiError && query.error.status === 404;
    return (
      <div
        role="alert"
        className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-destructive/40 p-4 text-sm"
      >
        <p className="text-destructive">
          {notFound
            ? 'This image does not exist or is not in the clusters and namespaces you can see.'
            : 'Could not load the image.'}
        </p>
        <Button variant="outline" size="sm" onClick={onClear}>
          <X aria-hidden />
          Clear image filter
        </Button>
      </div>
    );
  }
  const image = query.data;
  return (
    <section
      aria-label="Image filter"
      className="flex flex-col gap-3 rounded-lg border bg-muted/30 p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <Container className="mt-0.5 size-5 shrink-0 text-muted-foreground" aria-hidden />
          <div className="min-w-0">
            <p className="text-xs text-muted-foreground">Showing findings for image</p>
            <h2 className="font-mono text-sm font-semibold break-all">{image.reference}</h2>
            <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
              {image.digest && <span title={image.digest}>{shortDigest(image.digest)}</span>}
              {image.os && (
                <span>
                  {image.os}
                  {image.osEosl && (
                    <Badge variant="destructive" className="ml-1.5">
                      End of life
                    </Badge>
                  )}
                </span>
              )}
              {image.scannedAt && (
                <span title={formatDateTime(image.scannedAt)}>
                  Scanned {formatRelative(image.scannedAt)}
                </span>
              )}
              {image.scanner && <span>{image.scanner}</span>}
              <span>
                {formatNumber(image.workloads)} {image.workloads === 1 ? 'workload' : 'workloads'}{' '}
                in {formatNumber(image.clusters)} {image.clusters === 1 ? 'cluster' : 'clusters'}
              </span>
              <span>{formatNumber(image.totals.fixable)} with a fix</span>
            </p>
          </div>
        </div>
        <Button variant="outline" size="sm" onClick={onClear}>
          <X aria-hidden />
          Clear image filter
        </Button>
      </div>
      <SeverityBar counts={image.totals.bySeverity} className="max-w-2xl" />
    </section>
  );
}

/** Removable chip for the vulnerabilityId filter (links from a CVE's detail page). */
export function VulnerabilityFilterChip({ id, onClear }: { id: string; onClear: () => void }) {
  return (
    <div
      role="group"
      aria-label="Vulnerability filter"
      className="inline-flex items-center gap-2 self-start rounded-full border bg-muted/30 py-1 pr-1 pl-3 text-sm"
    >
      <Bug className="size-4 text-muted-foreground" aria-hidden />
      <span className="text-muted-foreground">Vulnerability</span>
      <Link
        to={`/vulnerabilities/${encodeURIComponent(id)}`}
        className="font-medium hover:underline"
      >
        {id}
      </Link>
      <button
        type="button"
        onClick={onClear}
        aria-label={`Clear vulnerability filter ${id}`}
        className="rounded-full p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
      >
        <X className="size-3.5" aria-hidden />
      </button>
    </div>
  );
}
