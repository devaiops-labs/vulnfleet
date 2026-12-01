import { useState, type SyntheticEvent } from 'react';
import { DEFAULT_SEVERITIES, SEVERITIES, type Severity } from '@vulnfleet/shared';
import { QueryState } from '@/components/dashboard/query-state';
import { Button } from '@/components/ui/button';
import { FormError } from '@/components/ui/input';
import { useAdminVulnerabilitySettings, useSaveSeverities } from '@/features/settings/queries';
import { errorMessage } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '@/lib/severity';

const SEVERITY_HINT: Record<Severity, string> = {
  CRITICAL: 'CVSS 9.0 to 10.0, or rated critical by the vendor.',
  HIGH: 'CVSS 7.0 to 8.9.',
  MEDIUM: 'CVSS 4.0 to 6.9.',
  LOW: 'CVSS 0.1 to 3.9.',
  UNKNOWN: 'Not rated yet, or a rating Trivy did not recognize.',
};

const sameSet = (a: readonly Severity[], b: readonly Severity[]) =>
  a.length === b.length && a.every((value) => b.includes(value));

function SeverityForm({ saved }: { saved: readonly Severity[] }) {
  const save = useSaveSeverities();
  const [selected, setSelected] = useState<readonly Severity[]>(saved);
  const toggle = (severity: Severity) => {
    setSelected((current) =>
      current.includes(severity)
        ? current.filter((value) => value !== severity)
        : SEVERITIES.filter((value) => value === severity || current.includes(value)),
    );
  };
  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    save.mutate([...selected]);
  };
  const dirty = !sameSet(selected, saved);
  return (
    <form
      aria-label="Severity levels"
      onSubmit={submit}
      className="grid max-w-2xl gap-4 rounded-lg border p-4"
    >
      <fieldset className="grid gap-2">
        <legend className="mb-2 text-lg font-semibold">Counted severities</legend>
        {SEVERITIES.map((severity) => {
          const checked = selected.includes(severity);
          return (
            <label
              key={severity}
              className="flex cursor-pointer items-start gap-3 rounded-md border p-3 has-[:checked]:border-foreground/40 has-[:checked]:bg-accent/50"
            >
              <input
                type="checkbox"
                className="mt-1 size-4"
                checked={checked}
                onChange={() => {
                  toggle(severity);
                }}
              />
              <span className="grid gap-0.5">
                <span className="inline-flex items-center gap-2 text-sm font-medium">
                  <span
                    data-severity-mark
                    aria-hidden
                    className="size-2.5 rounded-sm"
                    style={{ backgroundColor: SEVERITY_COLOR[severity] }}
                  />
                  {SEVERITY_LABEL[severity]}
                  {DEFAULT_SEVERITIES.includes(severity) && (
                    <span className="text-xs font-normal text-muted-foreground">(default)</span>
                  )}
                </span>
                <span className="text-xs text-muted-foreground">{SEVERITY_HINT[severity]}</span>
              </span>
            </label>
          );
        })}
      </fieldset>
      {selected.length === 0 && (
        <p role="alert" className="text-sm text-destructive">
          Select at least one severity.
        </p>
      )}
      <FormError message={save.error ? errorMessage(save.error) : null} />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" disabled={!dirty || selected.length === 0 || save.isPending}>
          Save
        </Button>
        <Button
          type="button"
          variant="outline"
          disabled={sameSet(selected, DEFAULT_SEVERITIES) || save.isPending}
          onClick={() => {
            setSelected(DEFAULT_SEVERITIES);
          }}
        >
          Use defaults
        </Button>
        {save.isSuccess && !dirty && (
          <span role="status" className="text-sm text-muted-foreground">
            Saved.
          </span>
        )}
      </div>
    </form>
  );
}

export function SettingsSeveritiesPage() {
  const settings = useAdminVulnerabilitySettings();
  return (
    <div className="grid gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Severity levels</h1>
        <p className="max-w-3xl text-sm text-muted-foreground">
          Only vulnerabilities of the selected severities are counted and listed, for everyone:
          totals, lists, charts, rankings, and CSV exports. Trend points recorded before a change
          keep the counts of their day.
        </p>
      </div>
      <QueryState query={settings} label="the settings">
        {(data) => (
          <div className="grid gap-4">
            {data.pendingClusters > 0 ? (
              <p
                role="status"
                className="max-w-2xl rounded-md border border-dashed p-3 text-sm text-muted-foreground"
              >
                Applying the change to {data.pendingClusters} cluster
                {data.pendingClusters === 1 ? '' : 's'}: numbers update within a minute.
              </p>
            ) : (
              data.updatedAt && (
                <p className="text-xs text-muted-foreground">
                  Last changed {formatDateTime(data.updatedAt)}. Applied to every cluster.
                </p>
              )
            )}
            {/* Keyed by the saved value: the form starts over after a save elsewhere. */}
            <SeverityForm key={data.severities.join()} saved={data.severities} />
          </div>
        )}
      </QueryState>
    </div>
  );
}
