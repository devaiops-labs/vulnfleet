import { Container, Download } from 'lucide-react';
import { useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { EcosystemTag, FixedVersion } from '@/components/dashboard/package';
import { EmptyState, QueryState } from '@/components/dashboard/query-state';
import { SeverityBadge, SeverityBar, SeverityShareBar } from '@/components/dashboard/severity';
import {
  DataTable,
  Pagination,
  rowClass,
  SortableTh,
  Td,
  Th,
  theadClass,
} from '@/components/dashboard/table';
import { Badge } from '@/components/ui/badge';
import { shortDigest } from '@/features/dashboard/finding-context';
import { useFindings, useImage } from '@/features/dashboard/queries';
import { ComponentsTable } from '@/features/sbom/components-table';
import { formatBytes } from '@/features/sbom/format';
import {
  cycloneDxHref,
  useSbomComponents,
  useSbomImage,
  useSbomStatus,
} from '@/features/sbom/queries';
import { SbomNotice } from '@/features/sbom/sbom-notice';
import { useSecretFindings, useSecretImage, useSecretStatus } from '@/features/secrets/queries';
import { SecretNotice } from '@/features/secrets/secret-notice';
import { SecretsTable } from '@/features/secrets/secrets-table';
import { secretSeverities } from '@/features/secrets/severity';
import { ApiError, toQueryString } from '@/lib/api';
import { formatDateTime, formatNumber, formatRelative, namespaceLabel } from '@/lib/format';
import { cn } from '@/lib/utils';

type Tab = 'vulnerabilities' | 'sbom' | 'secrets';

const isNotFound = (error: unknown) => error instanceof ApiError && error.status === 404;

function VulnerabilitiesTab({ imageId }: { imageId: string }) {
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState('-severity');
  const image = useImage(imageId);
  const findings = useFindings({ severity: [], page, sort }, { imageId });
  if (image.isError) {
    return (
      <EmptyState>
        {isNotFound(image.error)
          ? 'No vulnerability report of this image in the clusters and namespaces you can see.'
          : 'Could not load the vulnerabilities of this image.'}
      </EmptyState>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      {image.data && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-4">
          <div className="min-w-64 flex-1">
            <SeverityBar counts={image.data.totals.bySeverity} />
          </div>
          <p className="text-sm text-muted-foreground">
            {formatNumber(image.data.totals.occurrences)} occurrences ·{' '}
            {formatNumber(image.data.totals.uniqueVulnerabilities)} unique ·{' '}
            {formatNumber(image.data.totals.fixable)} with a fix
          </p>
          <Link
            to={`/findings${toQueryString({ imageId })}`}
            className="text-sm font-medium hover:underline"
          >
            Open in Findings
          </Link>
        </div>
      )}
      <QueryState query={findings} label="findings">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No vulnerabilities in this image.</EmptyState>
          ) : (
            <div className="flex flex-col gap-3">
              <DataTable>
                <thead className={theadClass}>
                  <tr>
                    <SortableTh
                      field="severity"
                      sort={sort}
                      defaultDescending
                      onSort={(s) => {
                        setSort(s);
                        setPage(1);
                      }}
                    >
                      Severity
                    </SortableTh>
                    <Th>Vulnerability</Th>
                    <SortableTh
                      field="packageName"
                      sort={sort}
                      onSort={(s) => {
                        setSort(s);
                        setPage(1);
                      }}
                    >
                      Package
                    </SortableTh>
                    <Th>Installed</Th>
                    <Th>Fixed in</Th>
                    <Th>Workload</Th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((f) => (
                    <tr key={f.id} className={rowClass}>
                      <Td>
                        <SeverityBadge severity={f.severity} />
                      </Td>
                      <Td>
                        <Link
                          to={`/vulnerabilities/${encodeURIComponent(f.vulnerabilityId)}`}
                          className="font-medium hover:underline"
                        >
                          {f.vulnerabilityId}
                        </Link>
                        {f.title && (
                          <div
                            className="max-w-xs truncate text-xs text-muted-foreground"
                            title={f.title}
                          >
                            {f.title}
                          </div>
                        )}
                      </Td>
                      <Td>
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-xs">{f.packageName}</span>
                          <EcosystemTag ecosystem={f.packageEcosystem} />
                        </div>
                      </Td>
                      <Td className="font-mono text-xs">{f.installedVersion || '—'}</Td>
                      <Td>
                        <FixedVersion version={f.fixedVersion} />
                      </Td>
                      <Td>
                        <div>{f.resourceName}</div>
                        <div className="text-xs text-muted-foreground">
                          {namespaceLabel(f.namespace)} · {f.clusterName}
                        </div>
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </DataTable>
              <Pagination
                page={data.page}
                pageSize={data.pageSize}
                total={data.total}
                onPage={setPage}
              />
            </div>
          )
        }
      </QueryState>
    </div>
  );
}

function SbomTab({ imageId }: { imageId: string }) {
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState('name');
  const [q, setQ] = useState('');
  const [text, setText] = useState('');
  const sbom = useSbomImage(imageId);
  const components = useSbomComponents({ page, sort, ...(q ? { q } : {}) }, imageId);
  if (sbom.isPending) {
    return (
      <p role="status" className="py-8 text-sm text-muted-foreground">
        Loading the SBOM…
      </p>
    );
  }
  if (sbom.isError) {
    return (
      <div className="flex flex-col gap-4">
        <SbomNotice />
        <EmptyState>
          {isNotFound(sbom.error)
            ? 'SBOM unavailable: no SBOM report of this image in the clusters and namespaces you can see.'
            : 'Could not load the SBOM of this image.'}
        </EmptyState>
      </div>
    );
  }
  const image = sbom.data;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-4">
        <dl className="flex flex-wrap gap-x-8 gap-y-2 text-sm">
          {[
            ['Components', formatNumber(image.components)],
            ['Licenses', formatNumber(image.licenses)],
            ['Dependencies', formatNumber(image.dependencies)],
            ['CycloneDX', image.specVersion ?? '—'],
            ['Scanner', image.scanner ?? '—'],
          ].map(([label, value]) => (
            <div key={label}>
              <dt className="text-xs text-muted-foreground">{label}</dt>
              <dd className="font-medium tabular-nums">{value}</dd>
            </div>
          ))}
        </dl>
        <a
          href={cycloneDxHref(imageId)}
          className="inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm"
        >
          <Download className="size-4" aria-hidden />
          Download CycloneDX ({formatBytes(image.bomBytes)})
        </a>
      </div>
      <form
        role="search"
        className="flex max-w-xl gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          setQ(text.trim());
          setPage(1);
        }}
      >
        <label className="sr-only" htmlFor="image-sbom-q">
          Search components
        </label>
        <input
          id="image-sbom-q"
          type="search"
          value={text}
          maxLength={200}
          placeholder="Component name, group, or purl"
          onChange={(event) => {
            setText(event.target.value);
          }}
          className="h-9 flex-1 rounded-md border bg-background px-2 text-sm"
        />
        <button type="submit" className="h-9 rounded-md border px-3 text-sm font-medium">
          Search
        </button>
      </form>
      <QueryState query={components} label="components">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No components match.</EmptyState>
          ) : (
            <ComponentsTable
              data={data}
              sort={sort}
              showImage={false}
              onSort={(s) => {
                setSort(s);
                setPage(1);
              }}
              onPage={setPage}
            />
          )
        }
      </QueryState>
    </div>
  );
}

function SecretsTab({ imageId }: { imageId: string }) {
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState('-severity');
  const summary = useSecretImage(imageId);
  const findings = useSecretFindings({ severity: [], page, sort }, imageId);
  if (summary.isPending) {
    return (
      <p role="status" className="py-8 text-sm text-muted-foreground">
        Loading the exposed secrets…
      </p>
    );
  }
  if (summary.isError) {
    return (
      <div className="flex flex-col gap-4">
        <SecretNotice />
        <EmptyState>
          {isNotFound(summary.error)
            ? 'Exposed secrets unavailable: no exposed secret report of this image in the clusters and namespaces you can see.'
            : 'Could not load the exposed secrets of this image.'}
        </EmptyState>
      </div>
    );
  }
  const image = summary.data;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-4">
        <div className="min-w-64 flex-1">
          <SeverityShareBar
            counts={image.bySeverity}
            severities={secretSeverities(image.bySeverity)}
            emptyLabel="No exposed secrets"
          />
        </div>
        <p className="text-sm text-muted-foreground">
          {formatNumber(image.secrets)} exposed secrets · {formatNumber(image.rules)} rules ·{' '}
          {formatNumber(image.workloads)} workloads
        </p>
        <Link
          to={`/secrets/findings${toQueryString({ imageId })}`}
          className="text-sm font-medium hover:underline"
        >
          Open in Findings
        </Link>
      </div>
      <QueryState query={findings} label="exposed secrets">
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState>No exposed secrets in this image.</EmptyState>
          ) : (
            <SecretsTable
              data={data}
              sort={sort}
              showImage={false}
              onSort={(s) => {
                setSort(s);
                setPage(1);
              }}
              onPage={setPage}
            />
          )
        }
      </QueryState>
    </div>
  );
}

/** One image, with its vulnerabilities, its SBOM (?tab=sbom), and its exposed secrets (?tab=secrets). */
export function ImagePage() {
  const { id = '' } = useParams();
  const [search, setSearch] = useSearchParams();
  const status = useSbomStatus();
  const sbomEnabled = status.data?.enabled ?? false;
  const secretStatus = useSecretStatus();
  const secretsEnabled = secretStatus.data?.enabled ?? false;
  const requested = search.get('tab');
  const tab: Tab =
    requested === 'sbom' && sbomEnabled
      ? 'sbom'
      : requested === 'secrets' && secretsEnabled
        ? 'secrets'
        : 'vulnerabilities';
  const image = useImage(id);
  const sbom = useSbomImage(id, sbomEnabled);
  const secrets = useSecretImage(id, secretsEnabled);
  const reference = image.data?.reference ?? sbom.data?.reference ?? secrets.data?.reference;
  const digest = image.data?.digest ?? sbom.data?.digest ?? secrets.data?.digest ?? '';
  const os = image.data?.os ?? sbom.data?.os ?? null;
  const scannedAt =
    image.data?.scannedAt ?? sbom.data?.scannedAt ?? secrets.data?.scannedAt ?? null;
  const loading =
    image.isPending || (sbomEnabled && sbom.isPending) || (secretsEnabled && secrets.isPending);

  if (!loading && !reference) {
    return (
      <div className="flex flex-col gap-4">
        <h1 className="text-2xl font-semibold tracking-tight">Image</h1>
        <p
          role="alert"
          className="rounded-md border border-destructive/40 p-4 text-sm text-destructive"
        >
          This image does not exist or is not in the clusters and namespaces you can see.
        </p>
        <Link to="/images" className="text-sm hover:underline">
          Back to images
        </Link>
      </div>
    );
  }

  const tabs: { key: Tab; label: string }[] = [
    { key: 'vulnerabilities', label: 'Vulnerabilities' },
    ...(sbomEnabled ? [{ key: 'sbom' as const, label: 'SBOM' }] : []),
    ...(secretsEnabled ? [{ key: 'secrets' as const, label: 'Exposed secrets' }] : []),
  ];
  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-start gap-3">
        <Container className="mt-1 size-6 shrink-0 text-muted-foreground" aria-hidden />
        <div className="min-w-0">
          <p className="text-xs text-muted-foreground">Image</p>
          <h1 className="font-mono text-lg font-semibold break-all">{reference ?? 'Loading…'}</h1>
          <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {digest && <span title={digest}>{shortDigest(digest)}</span>}
            {os && <span>{os}</span>}
            {image.data?.osEosl && <Badge variant="destructive">End of life</Badge>}
            {scannedAt && (
              <span title={formatDateTime(scannedAt)}>Scanned {formatRelative(scannedAt)}</span>
            )}
            {image.data && <span>{formatNumber(image.data.workloads)} workloads</span>}
          </div>
        </div>
      </div>
      <div role="tablist" aria-label="Image details" className="flex gap-1 border-b">
        {tabs.map((entry) => (
          <button
            key={entry.key}
            type="button"
            role="tab"
            id={`tab-${entry.key}`}
            aria-selected={tab === entry.key}
            aria-controls={`panel-${entry.key}`}
            onClick={() => {
              setSearch(
                (current) => {
                  const next = new URLSearchParams(current);
                  if (entry.key === 'vulnerabilities') next.delete('tab');
                  else next.set('tab', entry.key);
                  return next;
                },
                { replace: true },
              );
            }}
            className={cn(
              '-mb-px border-b-2 px-3 py-2 text-sm',
              tab === entry.key
                ? 'border-primary font-medium text-foreground'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
          >
            {entry.label}
          </button>
        ))}
      </div>
      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
        {tab === 'sbom' ? (
          <SbomTab imageId={id} />
        ) : tab === 'secrets' ? (
          <SecretsTab imageId={id} />
        ) : (
          <VulnerabilitiesTab imageId={id} />
        )}
      </div>
    </div>
  );
}
