import { CheckCircle2, CircleAlert, LogIn, TriangleAlert } from 'lucide-react';
import { useState, type ReactNode, type SyntheticEvent } from 'react';
import {
  SSO_BUTTON_LABEL_MAX,
  SSO_DEFAULT_BUTTON_LABEL,
  SSO_DEFAULT_SCOPES,
  type AdminSsoSettingsDto,
  type SsoProviderType,
  type SsoTestResultDto,
} from '@vulnfleet/shared';
import { QueryState } from '@/components/dashboard/query-state';
import { Badge } from '@/components/ui/badge';
import { Button, buttonVariants } from '@/components/ui/button';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import {
  useAdminSsoSettings,
  useRemoveSsoSettings,
  useSaveSsoSettings,
  useTestSsoConnection,
} from '@/features/settings/queries';
import { errorMessage } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import { cn } from '@/lib/utils';

interface FormState {
  type: SsoProviderType;
  enabled: boolean;
  issuerUrl: string;
  clientId: string;
  clientSecret: string;
  scopes: string;
  buttonLabel: string;
  autoRedirect: boolean;
}

function initialState(data: AdminSsoSettingsDto): FormState {
  const provider = data.provider;
  return {
    type: provider?.type ?? data.supportedTypes[0]?.type ?? 'keycloak-oidc',
    enabled: provider?.enabled ?? false,
    issuerUrl: provider?.issuerUrl ?? '',
    clientId: provider?.clientId ?? 'vulnfleet',
    clientSecret: '',
    scopes: provider?.scopes ?? SSO_DEFAULT_SCOPES,
    buttonLabel: provider?.buttonLabel ?? SSO_DEFAULT_BUTTON_LABEL,
    autoRedirect: provider?.autoRedirect ?? false,
  };
}

function Section({
  title,
  description,
  children,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="grid gap-4 rounded-lg border p-4">
      <div className="grid gap-1">
        <h2 className="text-lg font-semibold">{title}</h2>
        {description && <p className="text-sm text-muted-foreground">{description}</p>}
      </div>
      {children}
    </section>
  );
}

function Checkbox({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  hint: ReactNode;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label
      className={cn(
        'flex items-start gap-3 rounded-md border p-3 has-[:checked]:border-foreground/40 has-[:checked]:bg-accent/50',
        disabled ? 'cursor-not-allowed opacity-60' : 'cursor-pointer',
      )}
    >
      <input
        type="checkbox"
        className="mt-1 size-4"
        checked={checked}
        disabled={disabled}
        onChange={(event) => {
          onChange(event.target.checked);
        }}
      />
      <span className="grid gap-0.5">
        <span className="text-sm font-medium">{label}</span>
        <span className="text-xs text-muted-foreground">{hint}</span>
      </span>
    </label>
  );
}

const STEP_LABEL = { discovery: 'Discovery document', client: 'Client ID and secret' };

function TestResult({ result }: { result: SsoTestResultDto }) {
  return (
    <div
      role="status"
      aria-label="Connection test result"
      className={cn(
        'grid gap-2 rounded-md border p-3 text-sm',
        result.ok ? 'border-foreground/20' : 'border-destructive/40',
      )}
    >
      <p className="font-medium">
        {result.ok ? 'Connection test passed.' : 'Connection test failed.'}
      </p>
      <ul className="grid gap-1.5">
        {result.steps.map((step) => (
          <li key={step.name} className="flex items-start gap-2">
            {step.status === 'ok' ? (
              <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-emerald-600" />
            ) : step.status === 'warning' ? (
              <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-amber-600" />
            ) : (
              <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-destructive" />
            )}
            <span className="[overflow-wrap:anywhere]">
              <span className="font-medium">
                {STEP_LABEL[step.name]} ({step.status === 'ok' ? 'OK' : step.status}):
              </span>{' '}
              {step.message}
            </span>
          </li>
        ))}
      </ul>
      {result.provider && (
        <p className="text-xs text-muted-foreground">
          Logout at the provider: {result.provider.endSessionEndpoint ? 'supported' : 'not offered'}
          . Back-channel logout:{' '}
          {result.provider.backchannelLogoutSupported ? 'supported' : 'not advertised'}.
        </p>
      )}
    </div>
  );
}

function RegisterUrls({ urls }: { urls: AdminSsoSettingsDto['urls'] }) {
  if (!urls) {
    return (
      <p role="alert" className="text-sm text-destructive">
        PUBLIC_URL is not set: Vulnfleet does not know its own address, so single sign-on cannot be
        enabled. Set it to the address people use in the browser.
      </p>
    );
  }
  const rows: [string, string][] = [
    ['Valid redirect URI', urls.redirectUri],
    ['Valid post logout redirect URI', urls.postLogoutRedirectUri],
    ['Backchannel logout URL', urls.backchannelLogoutUri],
  ];
  return (
    <dl className="grid gap-2 text-sm sm:grid-cols-[max-content_1fr] sm:gap-x-4">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-muted-foreground">{label}</dt>
          <dd>
            <code className="rounded bg-muted px-1.5 py-0.5 text-xs [overflow-wrap:anywhere]">
              {value}
            </code>
          </dd>
        </div>
      ))}
    </dl>
  );
}

interface Mutations {
  save: ReturnType<typeof useSaveSsoSettings>;
  test: ReturnType<typeof useTestSsoConnection>;
  remove: ReturnType<typeof useRemoveSsoSettings>;
}

function SsoForm({ data, save, test, remove }: { data: AdminSsoSettingsDto } & Mutations) {
  const [form, setForm] = useState<FormState>(() => initialState(data));
  const provider = data.provider;
  const secretStored = provider?.clientSecretSet === true;

  const update = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setForm((current) => {
      const next = { ...current, [key]: value };
      // Nothing to redirect to while single sign-on is off.
      if (key === 'enabled' && value === false) next.autoRedirect = false;
      return next;
    });
    save.reset();
  };

  const connection = () => ({
    type: form.type,
    issuerUrl: form.issuerUrl.trim(),
    clientId: form.clientId.trim(),
    ...(form.clientSecret ? { clientSecret: form.clientSecret } : {}),
  });

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    save.mutate(
      {
        ...connection(),
        enabled: form.enabled,
        scopes: form.scopes.trim(),
        buttonLabel: form.buttonLabel.trim(),
        autoRedirect: form.enabled && form.autoRedirect,
      },
      {
        onSuccess: () => {
          setForm((current) => ({ ...current, clientSecret: '' }));
        },
      },
    );
  };

  const busy = save.isPending || test.isPending || remove.isPending;
  const canTest =
    form.issuerUrl.trim() !== '' &&
    form.clientId.trim() !== '' &&
    (form.clientSecret !== '' || secretStored);

  return (
    <form aria-label="Single sign on" onSubmit={submit} className="grid max-w-3xl gap-4">
      <Section
        title="Provider type"
        description="Identity providers this version of Vulnfleet supports. More types may come later."
      >
        <div className="grid gap-2" role="radiogroup" aria-label="Provider type">
          {data.supportedTypes.map((entry) => (
            <label
              key={entry.type}
              className="flex cursor-pointer items-start gap-3 rounded-md border p-3 has-[:checked]:border-foreground/40 has-[:checked]:bg-accent/50"
            >
              <input
                type="radio"
                name="type"
                className="mt-1 size-4"
                // A single supported type for now; the comparison is for the ones to come.
                // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition
                checked={form.type === entry.type}
                onChange={() => {
                  update('type', entry.type);
                }}
              />
              <span className="grid gap-0.5">
                <span className="text-sm font-medium">{entry.label}</span>
                <span className="text-xs text-muted-foreground">{entry.description}</span>
              </span>
            </label>
          ))}
        </div>
      </Section>

      <Section
        title="Keycloak client"
        description="Create a confidential OpenID Connect client in your realm (Client authentication on, Standard flow only) and register these addresses in it."
      >
        <RegisterUrls urls={data.urls} />
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <Field
              label="Issuer URL"
              hint="The realm address, for example https://keycloak.example.com/realms/vulnfleet."
            >
              {(props) => (
                <Input
                  {...props}
                  name="issuerUrl"
                  type="url"
                  required
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="https://keycloak.example.com/realms/vulnfleet"
                  value={form.issuerUrl}
                  onChange={(event) => {
                    update('issuerUrl', event.target.value);
                  }}
                />
              )}
            </Field>
          </div>
          <Field label="Client ID">
            {(props) => (
              <Input
                {...props}
                name="clientId"
                required
                autoComplete="off"
                spellCheck={false}
                value={form.clientId}
                onChange={(event) => {
                  update('clientId', event.target.value);
                }}
              />
            )}
          </Field>
          <Field
            label="Client secret"
            hint={
              secretStored
                ? 'Stored encrypted and never shown. Leave empty to keep it; enter it again if you change the issuer URL or client ID.'
                : 'From the client’s Credentials tab. Stored encrypted and never shown again.'
            }
          >
            {(props) => (
              <Input
                {...props}
                name="clientSecret"
                type="password"
                autoComplete="new-password"
                required={!secretStored}
                placeholder={secretStored ? '•••••••• (stored)' : ''}
                value={form.clientSecret}
                onChange={(event) => {
                  update('clientSecret', event.target.value);
                }}
              />
            )}
          </Field>
          <div className="sm:col-span-2">
            <Field label="Scopes" hint='Space-separated; must include "openid".'>
              {(props) => (
                <Input
                  {...props}
                  name="scopes"
                  required
                  spellCheck={false}
                  value={form.scopes}
                  onChange={(event) => {
                    update('scopes', event.target.value);
                  }}
                />
              )}
            </Field>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={!canTest || busy}
            onClick={() => {
              test.mutate(connection());
            }}
          >
            {test.isPending ? 'Testing…' : 'Test connection'}
          </Button>
          <span className="text-xs text-muted-foreground">
            Checks the discovery document and the client ID and secret, without saving.
          </span>
        </div>
        <FormError message={test.error ? errorMessage(test.error) : null} />
        {test.data && <TestResult result={test.data} />}
      </Section>

      <Section
        title="Sign-in page"
        description="How people reach Keycloak from the Vulnfleet sign-in page."
      >
        <Field label="Button text" hint="Shown on the button that opens Keycloak.">
          {(props) => (
            <Input
              {...props}
              name="buttonLabel"
              required
              maxLength={SSO_BUTTON_LABEL_MAX}
              value={form.buttonLabel}
              onChange={(event) => {
                update('buttonLabel', event.target.value);
              }}
            />
          )}
        </Field>
        <div className="grid gap-1.5">
          <span className="text-xs text-muted-foreground">Preview</span>
          <span aria-hidden className={cn(buttonVariants(), 'pointer-events-none w-full max-w-md')}>
            <LogIn aria-hidden />
            <span className="[overflow-wrap:anywhere]">
              {form.buttonLabel.trim() || SSO_DEFAULT_BUTTON_LABEL}
            </span>
          </span>
        </div>
        <Checkbox
          label="Hide the local sign-in form and redirect to Keycloak automatically"
          checked={form.enabled && form.autoRedirect}
          disabled={!form.enabled}
          onChange={(checked) => {
            update('autoRedirect', checked);
          }}
          hint={
            <>
              People who open Vulnfleet go straight to Keycloak. Local accounts keep working: they
              sign in at{' '}
              <code className="rounded bg-muted px-1 py-0.5">
                {data.urls?.localSignInUrl ?? '/login?local=1'}
              </code>
              , also linked below the button. Keep at least one local platform admin.
            </>
          }
        />
      </Section>

      <Section title="Status">
        <Checkbox
          label="Enable single sign-on"
          checked={form.enabled}
          onChange={(checked) => {
            update('enabled', checked);
          }}
          hint={
            <>
              Saving with this on runs the connection test first and refuses settings that fail it.
              New users start without any role and see no data until an admin adds them to a group.
              {!data.localLoginEnabled && (
                <>
                  {' '}
                  <strong className="font-medium text-foreground">
                    LOCAL_LOGIN_ENABLED=false: local accounts stop working once this is on.
                  </strong>
                </>
              )}
            </>
          }
        />
        <FormError message={save.error ? errorMessage(save.error) : null} />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={busy}>
            {save.isPending ? 'Saving…' : 'Save'}
          </Button>
          {provider && (
            <ConfirmButton
              size="default"
              confirmLabel="Remove single sign-on"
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

export function SettingsSsoPage() {
  const settings = useAdminSsoSettings();
  // Owned here, not by the form: the form starts over after a save, the results stay.
  const mutations = {
    save: useSaveSsoSettings(),
    test: useTestSsoConnection(),
    remove: useRemoveSsoSettings(),
  };
  return (
    <div className="grid gap-6">
      <div className="grid gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-semibold tracking-tight">Single sign on</h1>
          {settings.data && (
            <Badge variant="outline">
              {settings.data.provider?.enabled
                ? 'Enabled'
                : settings.data.provider
                  ? 'Disabled'
                  : 'Not configured'}
            </Badge>
          )}
        </div>
        <p className="max-w-3xl text-sm text-muted-foreground">
          Let people sign in with your identity provider. Users are created at their first sign-in
          and have no access until an admin adds them to a group or makes them a platform admin.
        </p>
        {settings.data?.provider && (
          <p className="text-xs text-muted-foreground">
            Last changed {formatDateTime(settings.data.provider.updatedAt)}
            {settings.data.provider.importedFromEnv &&
              ' (first imported from the OIDC_* variables)'}
            .
          </p>
        )}
      </div>
      <QueryState query={settings} label="the single sign-on settings">
        {(data) => (
          // Keyed by the saved version: the form starts over after a save or removal.
          <SsoForm key={data.provider?.updatedAt ?? 'none'} data={data} {...mutations} />
        )}
      </QueryState>
    </div>
  );
}
