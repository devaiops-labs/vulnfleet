import { CheckCircle2, CircleAlert } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import {
  SMTP_SECURITY,
  type AdminEmailSettingsDto,
  type EmailTestResultDto,
  type SmtpSecurity,
  type UpdateEmailSettingsBody,
} from '@vulnfleet/shared';
import { QueryState } from '@/components/dashboard/query-state';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import { Checkbox, Section } from '@/components/ui/settings-section';
import {
  useAdminEmailSettings,
  useRemoveEmailSettings,
  useSaveEmailSettings,
  useTestEmailSettings,
} from '@/features/settings/queries';
import { errorMessage } from '@/lib/api';
import { formatDateTime, formatNumber } from '@/lib/format';
import { cn } from '@/lib/utils';

const SECURITY: Record<SmtpSecurity, { label: string; hint: string; port: number }> = {
  STARTTLS: {
    label: 'STARTTLS',
    hint: 'Connects in plain text and upgrades to TLS before anything is sent; refused if the server does not offer it. Usually port 587.',
    port: 587,
  },
  TLS: { label: 'TLS', hint: 'TLS from the first byte. Usually port 465.', port: 465 },
  NONE: {
    label: 'None',
    hint: 'No encryption, and no user name or password. Only for a relay on the same host or a trusted network. Usually port 25.',
    port: 25,
  },
};

interface FormState {
  enabled: boolean;
  host: string;
  port: string;
  security: SmtpSecurity;
  username: string;
  password: string;
  /** The stored password is removed on save. */
  clearPassword: boolean;
  fromAddress: string;
  fromName: string;
  allowedDomains: string;
}

function initialState(data: AdminEmailSettingsDto): FormState {
  const settings = data.settings;
  return {
    enabled: settings?.enabled ?? false,
    host: settings?.host ?? '',
    port: String(settings?.port ?? SECURITY.STARTTLS.port),
    security: settings?.security ?? 'STARTTLS',
    username: settings?.username ?? '',
    password: '',
    clearPassword: false,
    fromAddress: settings?.fromAddress ?? '',
    fromName: settings?.fromName ?? '',
    allowedDomains: settings?.allowedDomains.join(', ') ?? '',
  };
}

function TestResult({ result }: { result: EmailTestResultDto }) {
  return (
    <p
      role="status"
      aria-label="Test result"
      className={cn(
        'flex items-start gap-2 rounded-md border p-3 text-sm [overflow-wrap:anywhere]',
        result.ok ? 'border-foreground/20' : 'border-destructive/40',
      )}
    >
      {result.ok ? (
        <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-emerald-600" />
      ) : (
        <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-destructive" />
      )}
      <span>
        <span className="font-medium">{result.ok ? 'Sent. ' : 'Failed. '}</span>
        {result.message}
      </span>
    </p>
  );
}

interface Mutations {
  save: ReturnType<typeof useSaveEmailSettings>;
  test: ReturnType<typeof useTestEmailSettings>;
  remove: ReturnType<typeof useRemoveEmailSettings>;
}

function EmailForm({ data, save, test, remove }: { data: AdminEmailSettingsDto } & Mutations) {
  const [form, setForm] = useState<FormState>(() => initialState(data));
  const [testTo, setTestTo] = useState('');
  const stored = data.settings;
  const passwordStored = stored?.passwordSet === true && !form.clearPassword;
  const plain = form.security === 'NONE';

  const update = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setForm((current) => {
      const next = { ...current, [key]: value };
      // Follow the usual port of the security mode while it was left at a usual port.
      if (key === 'security') {
        const usual = Object.values(SECURITY).map((entry) => String(entry.port));
        if (usual.includes(current.port)) next.port = String(SECURITY[value as SmtpSecurity].port);
        if (value === 'NONE') {
          next.username = '';
          next.password = '';
        }
      }
      return next;
    });
    save.reset();
  };

  const body = (): UpdateEmailSettingsBody => {
    const username = plain ? '' : form.username.trim();
    return {
      enabled: form.enabled,
      host: form.host.trim(),
      port: Number(form.port),
      security: form.security,
      username: username === '' ? null : username,
      ...(form.password !== ''
        ? { password: form.password }
        : form.clearPassword || username === ''
          ? { password: null }
          : {}),
      fromAddress: form.fromAddress.trim(),
      fromName: form.fromName.trim() === '' ? null : form.fromName.trim(),
      allowedDomains: form.allowedDomains
        .split(/[\s,;]+/)
        .map((domain) => domain.trim())
        .filter(Boolean),
    };
  };

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    save.mutate(body(), {
      onSuccess: () => {
        setForm((current) => ({ ...current, password: '', clearPassword: false }));
      },
    });
  };

  const busy = save.isPending || test.isPending || remove.isPending;

  return (
    <form aria-label="Email" onSubmit={submit} className="grid max-w-3xl gap-4">
      <Section
        title="SMTP server"
        description="The mail server Vulnfleet sends through, such as your company relay or a mail service. TLS certificates are always verified; add a private CA with NODE_EXTRA_CA_CERTS."
      >
        <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_8rem]">
          <Field label="Server" hint="Host name or IP address, without a scheme or port.">
            {(props) => (
              <Input
                {...props}
                name="host"
                required
                autoComplete="off"
                spellCheck={false}
                placeholder="smtp.example.com"
                value={form.host}
                onChange={(event) => {
                  update('host', event.target.value);
                }}
              />
            )}
          </Field>
          <Field label="Port">
            {(props) => (
              <Input
                {...props}
                name="port"
                type="number"
                required
                min={1}
                max={65535}
                value={form.port}
                onChange={(event) => {
                  update('port', event.target.value);
                }}
              />
            )}
          </Field>
        </div>
        <div className="grid gap-2" role="radiogroup" aria-label="Security">
          <span className="text-sm font-medium">Security</span>
          {SMTP_SECURITY.map((value) => (
            <label
              key={value}
              className="flex cursor-pointer items-start gap-3 rounded-md border p-3 has-[:checked]:border-foreground/40 has-[:checked]:bg-accent/50"
            >
              <input
                type="radio"
                name="security"
                className="mt-1 size-4"
                checked={form.security === value}
                onChange={() => {
                  update('security', value);
                }}
              />
              <span className="grid gap-0.5">
                <span className="text-sm font-medium">{SECURITY[value].label}</span>
                <span className="text-xs text-muted-foreground">{SECURITY[value].hint}</span>
              </span>
            </label>
          ))}
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field
            label="User name (optional)"
            hint={
              plain
                ? 'Credentials are only sent over TLS or STARTTLS.'
                : 'Leave empty for a relay without authentication.'
            }
          >
            {(props) => (
              <Input
                {...props}
                name="username"
                autoComplete="off"
                spellCheck={false}
                disabled={plain}
                value={form.username}
                onChange={(event) => {
                  update('username', event.target.value);
                }}
              />
            )}
          </Field>
          <Field
            label="Password"
            hint={
              passwordStored
                ? 'Stored encrypted and never shown. Leave empty to keep it; enter it again if you change the server or user name.'
                : 'Stored encrypted and never shown again.'
            }
          >
            {(props) => (
              <Input
                {...props}
                name="password"
                type="password"
                autoComplete="new-password"
                disabled={plain || form.username.trim() === ''}
                required={!plain && form.username.trim() !== '' && !passwordStored}
                placeholder={passwordStored ? '•••••••• (stored)' : ''}
                value={form.password}
                onChange={(event) => {
                  update('password', event.target.value);
                }}
              />
            )}
          </Field>
        </div>
      </Section>

      <Section
        title="Messages"
        description="The sender of every message, and who reports may be sent to."
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="From address" hint="Must be accepted by the server for this account.">
            {(props) => (
              <Input
                {...props}
                name="fromAddress"
                type="email"
                required
                placeholder="vulnfleet@example.com"
                value={form.fromAddress}
                onChange={(event) => {
                  update('fromAddress', event.target.value);
                }}
              />
            )}
          </Field>
          <Field label="From name (optional)">
            {(props) => (
              <Input
                {...props}
                name="fromName"
                maxLength={100}
                placeholder="Vulnfleet"
                value={form.fromName}
                onChange={(event) => {
                  update('fromName', event.target.value);
                }}
              />
            )}
          </Field>
          <div className="sm:col-span-2">
            <Field
              label="Allowed recipient domains (optional)"
              hint="Comma-separated, such as example.com, example.org. Reports can only be sent to these domains and their subdomains. Leave empty to allow any address."
            >
              {(props) => (
                <Input
                  {...props}
                  name="allowedDomains"
                  spellCheck={false}
                  placeholder="example.com"
                  value={form.allowedDomains}
                  onChange={(event) => {
                    update('allowedDomains', event.target.value);
                  }}
                />
              )}
            </Field>
          </div>
        </div>
        <p className="text-xs text-muted-foreground">
          Each report covers one namespace of one cluster, up to {formatNumber(data.limits.maxRows)}{' '}
          findings and {formatNumber(Math.round(data.limits.maxAttachmentBytes / 1_048_576))} MB,
          and each person can send {formatNumber(data.limits.perUserPerHour)} reports per hour
          (EMAIL_REPORT_MAX_ROWS, EMAIL_REPORT_MAX_BYTES, EMAIL_REPORTS_PER_HOUR).
        </p>
      </Section>

      <Section
        title="Test"
        description="Sends a message with the values above, without saving them."
      >
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-64 flex-1">
            <Field label="Send a test message to">
              {(props) => (
                <Input
                  {...props}
                  type="email"
                  placeholder="you@example.com"
                  value={testTo}
                  onChange={(event) => {
                    setTestTo(event.target.value);
                  }}
                />
              )}
            </Field>
          </div>
          <Button
            type="button"
            variant="outline"
            disabled={
              busy ||
              testTo.trim() === '' ||
              form.host.trim() === '' ||
              form.fromAddress.trim() === ''
            }
            onClick={() => {
              test.mutate({ settings: body(), to: testTo.trim() });
            }}
          >
            {test.isPending ? 'Sending…' : 'Send test message'}
          </Button>
        </div>
        <FormError message={test.error ? errorMessage(test.error) : null} />
        {test.data && <TestResult result={test.data} />}
      </Section>

      <Section title="Status">
        <Checkbox
          label="Enable email"
          checked={form.enabled}
          onChange={(checked) => {
            update('enabled', checked);
          }}
          hint="Lets people email the findings of a namespace from the Findings page, to the domains allowed above. Every report is recorded in the audit log."
        />
        {stored?.passwordSet && !plain && (
          <Checkbox
            label="Remove the stored password"
            checked={form.clearPassword}
            onChange={(checked) => {
              update('clearPassword', checked);
            }}
            hint="For a server that no longer needs one. Also clear the user name."
          />
        )}
        <FormError message={save.error ? errorMessage(save.error) : null} />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={busy}>
            {save.isPending ? 'Saving…' : 'Save'}
          </Button>
          {stored && (
            <ConfirmButton
              size="default"
              confirmLabel="Remove the email settings"
              disabled={busy}
              onConfirm={() => {
                remove.mutate(undefined);
              }}
            >
              Remove
            </ConfirmButton>
          )}
          {save.isSuccess && (
            <span role="status" className="text-sm text-muted-foreground">
              Saved.
            </span>
          )}
        </div>
        <FormError message={remove.error ? errorMessage(remove.error) : null} />
      </Section>
    </form>
  );
}

export function SettingsEmailPage() {
  const settings = useAdminEmailSettings();
  // Owned here, not by the form: the form starts over after a save, the results stay.
  const mutations = {
    save: useSaveEmailSettings(),
    test: useTestEmailSettings(),
    remove: useRemoveEmailSettings(),
  };
  return (
    <div className="grid gap-6">
      <div className="grid gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-semibold tracking-tight">Email</h1>
          {settings.data && (
            <Badge variant="outline">
              {settings.data.settings?.enabled
                ? 'Enabled'
                : settings.data.settings
                  ? 'Disabled'
                  : 'Not configured'}
            </Badge>
          )}
        </div>
        <p className="max-w-3xl text-sm text-muted-foreground">
          Outgoing email (SMTP), used to send findings reports from the Findings page.
        </p>
        {settings.data?.settings && (
          <p className="text-xs text-muted-foreground">
            Last changed {formatDateTime(settings.data.settings.updatedAt)}.
          </p>
        )}
      </div>
      <QueryState query={settings} label="the email settings">
        {(data) => (
          // Keyed by the saved version: the form starts over after a save or removal.
          <EmailForm key={data.settings?.updatedAt ?? 'none'} data={data} {...mutations} />
        )}
      </QueryState>
    </div>
  );
}
