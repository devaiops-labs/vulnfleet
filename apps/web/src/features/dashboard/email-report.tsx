import { FileText, Mail } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Field, FormError, Input } from '@/components/ui/input';
import { useEmailStatus, useSendFindingsReport } from '@/features/settings/queries';
import { ApiError, errorMessage, toQueryString } from '@/lib/api';
import { formatNumber } from '@/lib/format';
import { useFilterOptions } from './queries';
import type { ListParams } from './use-list-params';

/** The filters of the Findings page that go into an emailed report. */
export interface ReportFilters {
  params: ListParams;
  vulnerabilityId?: string | undefined;
  imageId?: string | undefined;
}

function sendError(error: unknown): string {
  if (error instanceof ApiError && error.status === 502) {
    return 'The mail server did not accept the message. A platform admin can check the email settings and the audit log.';
  }
  return errorMessage(error);
}

/**
 * "Email report" on the Findings page (docs/adr/0019): only when email is configured, and
 * only once a cluster and a namespace are both selected, to keep reports small.
 */
export function EmailReportButton({
  filters,
  open,
  onToggle,
}: {
  filters: ReportFilters;
  open: boolean;
  onToggle: () => void;
}) {
  const status = useEmailStatus();
  if (!status.data?.enabled) return null;
  const ready = Boolean(filters.params.clusterId) && Boolean(filters.params.namespace);
  return (
    <Button
      variant="outline"
      aria-expanded={open}
      disabled={!ready}
      title={ready ? undefined : 'Select a cluster and a namespace to email this report'}
      onClick={onToggle}
    >
      <Mail aria-hidden />
      Email report
    </Button>
  );
}

const linkClass = 'inline-flex h-9 items-center gap-2 rounded-md border px-3 text-sm';

/**
 * "Export PDF" on the Findings page (docs/adr/0022): the report that is emailed, as a PDF
 * download. Like the email, it needs a cluster and a namespace; it does not need email.
 */
export function PdfReportLink({ filters }: { filters: ReportFilters }) {
  const { params } = filters;
  const ready = Boolean(params.clusterId) && Boolean(params.namespace);
  if (!ready) {
    return (
      <span
        role="link"
        aria-disabled="true"
        title="Select a cluster and a namespace to export this report as PDF"
        className={`${linkClass} cursor-not-allowed text-muted-foreground opacity-60`}
      >
        <FileText className="size-4" aria-hidden />
        Export PDF
      </span>
    );
  }
  const href = `/api/v1/findings/report.pdf${toQueryString({
    clusterId: params.clusterId,
    namespace: params.namespace,
    severity: params.severity,
    fixable: params.fixable,
    q: params.q,
    vulnerabilityId: filters.vulnerabilityId,
    imageId: filters.imageId,
  })}`;
  return (
    <a className={linkClass} href={href} title="The report that is emailed, as a PDF">
      <FileText className="size-4" aria-hidden />
      Export PDF
    </a>
  );
}

export function EmailReportForm({
  filters,
  onDone,
}: {
  filters: ReportFilters;
  onDone: () => void;
}) {
  const status = useEmailStatus();
  const options = useFilterOptions();
  const send = useSendFindingsReport();
  const [to, setTo] = useState('');
  const [note, setNote] = useState('');
  const { params } = filters;
  const clusterId = params.clusterId;
  const namespace = params.namespace;
  if (!clusterId || !namespace) return null;
  const cluster = options.data?.clusters.find((entry) => entry.id === clusterId);
  const domains = status.data?.allowedDomains ?? [];

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    send.mutate({
      clusterId,
      namespace,
      ...(params.severity.length > 0 ? { severity: params.severity.join(',') } : {}),
      ...(params.fixable ? { fixable: params.fixable } : {}),
      ...(params.q ? { q: params.q } : {}),
      ...(params.sort ? { sort: params.sort } : {}),
      ...(filters.vulnerabilityId ? { vulnerabilityId: filters.vulnerabilityId } : {}),
      ...(filters.imageId ? { imageId: filters.imageId } : {}),
      to: to.trim(),
      note: note.trim() === '' ? null : note.trim(),
    });
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Email this report</CardTitle>
        <CardDescription>
          The findings of <span className="font-medium text-foreground">{namespace}</span> in{' '}
          <span className="font-medium text-foreground">
            {cluster?.displayName ?? 'this cluster'}
          </span>
          , with the filters in use: the 50 most severe in the message, with a link to the full
          report, and every finding in a CSV attachment. The report is recorded in the audit log.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-3 md:grid-cols-[minmax(0,20rem)_minmax(0,1fr)]"
          onSubmit={submit}
          aria-label="Email this report"
        >
          <Field
            label="To"
            hint={
              domains.length > 0 ? `One address at ${domains.join(', ')}.` : 'One email address.'
            }
          >
            {(props) => (
              <Input
                {...props}
                type="email"
                required
                maxLength={254}
                autoComplete="email"
                placeholder="team@example.com"
                value={to}
                onChange={(event) => {
                  setTo(event.target.value);
                  send.reset();
                }}
              />
            )}
          </Field>
          <Field label="Note (optional)" hint="Added to the message. Up to 500 characters.">
            {(props) => (
              <Input
                {...props}
                maxLength={500}
                placeholder="Please patch the critical ones this week."
                value={note}
                onChange={(event) => {
                  setNote(event.target.value);
                }}
              />
            )}
          </Field>
          <div className="grid gap-3 md:col-span-2">
            <FormError message={send.error ? sendError(send.error) : null} />
            {send.data && (
              <p role="status" className="text-sm text-muted-foreground">
                Sent to {send.data.to}: {formatNumber(send.data.rows)}{' '}
                {send.data.rows === 1 ? 'finding' : 'findings'}.
              </p>
            )}
            <div className="flex gap-2">
              <Button type="submit" disabled={send.isPending}>
                <Mail aria-hidden />
                {send.isPending ? 'Sending…' : 'Send'}
              </Button>
              <Button type="button" variant="outline" onClick={onDone}>
                {send.isSuccess ? 'Close' : 'Cancel'}
              </Button>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
