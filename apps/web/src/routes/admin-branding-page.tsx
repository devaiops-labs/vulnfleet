import { ImageOff, RotateCcw, Upload } from 'lucide-react';
import { useId, useMemo, useState, type SyntheticEvent } from 'react';
import {
  accentContrastIssues,
  accentForeground,
  BRAND,
  BRANDING_ASSET_MAX_BYTES,
  BRANDING_ASSET_MAX_PIXELS,
  contrastRatio,
  defaultFooterText,
  footerTextOf,
  DARK_BACKGROUND,
  LIGHT_BACKGROUND,
  MIN_ACCENT_CONTRAST,
  THEME_PREFERENCES,
  updateBrandingSchema,
  type BrandingAssetKind,
  type BrandingDto,
  type ThemePreference,
  type UpdateBrandingInput,
} from '@vulnfleet/shared';
import { Button, buttonVariants } from '@/components/ui/button';
import { ConfirmButton } from '@/components/ui/confirm-button';
import { Field, FormError, Input } from '@/components/ui/input';
import {
  accentVariables,
  BrandHeading,
  BrandMark,
  useBranding,
  type StyleWithVariables,
} from '@/features/branding/branding';
import {
  useRemoveBrandingAsset,
  useResetBranding,
  useSaveBranding,
  useUploadBrandingAsset,
} from '@/features/branding/queries';
import { errorMessage } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { Theme } from '@/lib/theme';
import { cn } from '@/lib/utils';

const DEFAULT_ACCENT = '#2563eb';
const THEME_LABEL: Record<ThemePreference, string> = {
  system: 'Follow the operating system',
  light: 'Light',
  dark: 'Dark',
};

interface Draft {
  productName: string;
  tagline: string;
  useAccent: boolean;
  accentColor: string;
  defaultTheme: ThemePreference;
  loginMessage: string;
  footerText: string;
  showFooter: boolean;
}

function draftFrom(branding: BrandingDto): Draft {
  return {
    productName: branding.productName,
    tagline: branding.tagline,
    useAccent: branding.accentColor !== null,
    accentColor: branding.accentColor ?? DEFAULT_ACCENT,
    defaultTheme: branding.defaultTheme,
    loginMessage: branding.loginMessage ?? '',
    footerText: branding.footerText ?? '',
    showFooter: branding.showFooter,
  };
}

function toInput(draft: Draft): UpdateBrandingInput {
  return {
    productName: draft.productName,
    tagline: draft.tagline,
    accentColor: draft.useAccent ? draft.accentColor.toLowerCase() : null,
    defaultTheme: draft.defaultTheme,
    loginMessage: draft.loginMessage.trim() === '' ? null : draft.loginMessage,
    footerText: draft.footerText.trim() === '' ? null : draft.footerText.trim(),
    showFooter: draft.showFooter,
  };
}

const textareaClass =
  'min-h-24 w-full rounded-md border bg-background px-3 py-2 text-sm shadow-xs outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50';
const selectClass =
  'h-9 w-full rounded-md border bg-background px-3 text-sm shadow-xs outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50';

export function AdminBrandingPage() {
  const branding = useBranding();
  const save = useSaveBranding();
  const reset = useResetBranding();
  const [draft, setDraft] = useState<Draft>(() => draftFrom(branding));
  const [saved, setSaved] = useState(false);

  // When the stored branding changes (loaded, saved, or reset), start from it again.
  const stored = JSON.stringify(draftFrom(branding));
  const [base, setBase] = useState(stored);
  if (base !== stored) {
    setBase(stored);
    setDraft(JSON.parse(stored) as Draft);
  }

  const input = toInput(draft);
  const validation = updateBrandingSchema.safeParse(input);
  const dirty = JSON.stringify(draft) !== stored;
  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => {
    setSaved(false);
    setDraft((current) => ({ ...current, [key]: value }));
  };

  const submit = (event: SyntheticEvent) => {
    event.preventDefault();
    if (!validation.success) return;
    save.mutate(validation.data, {
      onSuccess: () => {
        setSaved(true);
      },
    });
  };

  const preview: BrandingDto = {
    ...branding,
    productName: draft.productName.trim() || BRAND.name,
    tagline: draft.tagline.trim(),
    accentColor: input.accentColor,
    accentForeground: input.accentColor ? accentForeground(input.accentColor) : null,
    defaultTheme: draft.defaultTheme,
    loginMessage: input.loginMessage,
    footerText: input.footerText,
    showFooter: input.showFooter,
  };

  return (
    <div className="grid gap-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Branding</h1>
        <p className="text-sm text-muted-foreground">
          Your company&apos;s name, logo, and colors, on every screen and on the sign-in page.
          {branding.updatedAt && ` Last changed ${formatDateTime(branding.updatedAt)}.`}
        </p>
      </div>

      <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,34rem)]">
        <div className="grid gap-6">
          <form
            aria-label="Branding settings"
            onSubmit={submit}
            className="grid gap-4 rounded-lg border p-4"
          >
            <h2 className="text-lg font-semibold">Name and text</h2>
            <div className="grid gap-4 md:grid-cols-2">
              <Field
                label="Product name"
                hint="Up to 40 characters. Shown in the header and the browser tab."
              >
                {(props) => (
                  <Input
                    {...props}
                    required
                    maxLength={40}
                    value={draft.productName}
                    onChange={(event) => {
                      set('productName', event.target.value);
                    }}
                  />
                )}
              </Field>
              <Field label="Tagline" hint="Optional, up to 120 characters.">
                {(props) => (
                  <Input
                    {...props}
                    maxLength={120}
                    value={draft.tagline}
                    onChange={(event) => {
                      set('tagline', event.target.value);
                    }}
                  />
                )}
              </Field>
            </div>
            <Field
              label="Sign-in message"
              hint="Optional, up to 500 characters of plain text (no links or formatting). Shown above the sign-in options, e.g. a usage notice."
            >
              {(props) => (
                <textarea
                  {...props}
                  maxLength={500}
                  className={textareaClass}
                  value={draft.loginMessage}
                  onChange={(event) => {
                    set('loginMessage', event.target.value);
                  }}
                />
              )}
            </Field>

            <h2 className="mt-2 text-lg font-semibold">Footer</h2>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                className="size-4"
                checked={draft.showFooter}
                onChange={(event) => {
                  set('showFooter', event.target.checked);
                }}
              />
              Show a footer at the bottom of every page
            </label>
            <Field
              label="Footer text"
              hint={`Optional, up to 200 characters of plain text. Empty: "${defaultFooterText(draft.productName.trim() || BRAND.name)}"`}
            >
              {(props) => (
                <Input
                  {...props}
                  maxLength={200}
                  disabled={!draft.showFooter}
                  placeholder={defaultFooterText(draft.productName.trim() || BRAND.name)}
                  value={draft.footerText}
                  onChange={(event) => {
                    set('footerText', event.target.value);
                  }}
                />
              )}
            </Field>

            <h2 className="mt-2 text-lg font-semibold">Look</h2>
            <div className="grid gap-4 md:grid-cols-2">
              <AccentField draft={draft} set={set} />
              <Field
                label="Default theme"
                hint="For people who have not picked one with the theme button."
              >
                {(props) => (
                  <select
                    {...props}
                    className={selectClass}
                    value={draft.defaultTheme}
                    onChange={(event) => {
                      set('defaultTheme', event.target.value as ThemePreference);
                    }}
                  >
                    {THEME_PREFERENCES.map((value) => (
                      <option key={value} value={value}>
                        {THEME_LABEL[value]}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
            </div>

            {!validation.success && (
              <FormError
                message={validation.error.issues.map((issue) => issue.message).join(' ')}
              />
            )}
            <FormError message={save.error ? errorMessage(save.error) : null} />
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" disabled={!dirty || !validation.success || save.isPending}>
                {save.isPending ? 'Saving…' : 'Save changes'}
              </Button>
              <Button
                variant="outline"
                disabled={!dirty}
                onClick={() => {
                  setDraft(JSON.parse(stored) as Draft);
                }}
              >
                Discard changes
              </Button>
              {saved && !dirty && (
                <p role="status" className="text-sm text-success">
                  Saved. Everyone sees the new branding on their next page load.
                </p>
              )}
            </div>
          </form>

          <section aria-labelledby="images-heading" className="grid gap-4 rounded-lg border p-4">
            <div>
              <h2 id="images-heading" className="text-lg font-semibold">
                Logo and favicon
              </h2>
              <p className="text-sm text-muted-foreground">
                Saved as soon as you choose a file. Up to {BRANDING_ASSET_MAX_BYTES / 1024} KB and{' '}
                {BRANDING_ASSET_MAX_PIXELS}×{BRANDING_ASSET_MAX_PIXELS} pixels. SVG is not accepted.
              </p>
            </div>
            <div className="grid gap-4 md:grid-cols-3">
              <AssetSlot
                kind="logo-light"
                label="Logo, light theme"
                hint="PNG, JPEG, or WebP, on a transparent or light background. Shown 24 px high in the header and up to 56 px high, at the card width, on the sign-in page."
                accept="image/png,image/jpeg,image/webp"
                url={branding.logoLightUrl}
                surface="light"
              />
              <AssetSlot
                kind="logo-dark"
                label="Logo, dark theme"
                hint="Optional. Without it, the light-theme logo is used."
                accept="image/png,image/jpeg,image/webp"
                url={branding.logoDarkUrl}
                surface="dark"
              />
              <AssetSlot
                kind="favicon"
                label="Favicon"
                hint="PNG or ICO, square (32×32 or 64×64)."
                accept="image/png,image/x-icon,.ico"
                url={branding.faviconUrl}
                surface="light"
              />
            </div>
          </section>

          <section
            aria-labelledby="reset-heading"
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-destructive/30 p-4"
          >
            <div>
              <h2 id="reset-heading" className="font-semibold">
                Reset to defaults
              </h2>
              <p className="text-sm text-muted-foreground">
                Back to the {BRAND.name} name, colors, and logo. Removes the uploaded images.
              </p>
            </div>
            <ConfirmButton
              confirmLabel="Reset branding"
              disabled={!branding.customized || reset.isPending}
              onConfirm={() => {
                reset.mutate();
              }}
            >
              <RotateCcw aria-hidden />
              Reset to defaults
            </ConfirmButton>
            <FormError message={reset.error ? errorMessage(reset.error) : null} />
          </section>
        </div>

        <BrandingPreview branding={preview} />
      </div>
    </div>
  );
}

function AccentField({
  draft,
  set,
}: {
  draft: Draft;
  set: <K extends keyof Draft>(key: K, value: Draft[K]) => void;
}) {
  const id = useId();
  const hex = draft.accentColor.toLowerCase();
  const valid = /^#[0-9a-f]{6}$/.test(hex);
  const issues = valid ? accentContrastIssues(hex) : [];
  return (
    <fieldset className="grid content-start gap-1.5">
      <legend className="mb-1.5 text-sm font-medium">Accent color</legend>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={draft.useAccent}
          onChange={(event) => {
            set('useAccent', event.target.checked);
          }}
        />
        Use a custom accent color (buttons, focus rings, the active menu item)
      </label>
      {draft.useAccent && (
        <>
          <div className="flex items-center gap-2">
            <input
              type="color"
              aria-label="Pick the accent color"
              className="h-9 w-12 cursor-pointer rounded-md border bg-background p-1"
              value={valid ? hex : DEFAULT_ACCENT}
              onChange={(event) => {
                set('accentColor', event.target.value);
              }}
            />
            <Input
              id={id}
              aria-label="Accent color (hex)"
              aria-describedby={`${id}-contrast`}
              aria-invalid={!valid || issues.length > 0}
              className="max-w-32 font-mono"
              maxLength={7}
              value={draft.accentColor}
              onChange={(event) => {
                set('accentColor', event.target.value.trim());
              }}
            />
          </div>
          <div id={`${id}-contrast`} className="grid gap-0.5 text-xs">
            {valid ? (
              <>
                <ContrastLine
                  label="On the light theme"
                  ratio={contrastRatio(hex, LIGHT_BACKGROUND)}
                />
                <ContrastLine
                  label="On the dark theme"
                  ratio={contrastRatio(hex, DARK_BACKGROUND)}
                />
              </>
            ) : (
              <p className="text-destructive">Use a color like #2563eb.</p>
            )}
          </div>
        </>
      )}
    </fieldset>
  );
}

function ContrastLine({ label, ratio }: { label: string; ratio: number }) {
  const ok = ratio >= MIN_ACCENT_CONTRAST;
  return (
    <p className={ok ? 'text-muted-foreground' : 'text-destructive'}>
      {label}: {ratio.toFixed(2)}:1 {ok ? '(passes)' : `(needs ${String(MIN_ACCENT_CONTRAST)}:1)`}
    </p>
  );
}

function AssetSlot({
  kind,
  label,
  hint,
  accept,
  url,
  surface,
}: {
  kind: BrandingAssetKind;
  label: string;
  hint: string;
  accept: string;
  url: string | null;
  surface: Theme;
}) {
  const id = useId();
  const upload = useUploadBrandingAsset();
  const remove = useRemoveBrandingAsset();
  const [localError, setLocalError] = useState<string | null>(null);
  const error =
    localError ??
    (upload.error ? errorMessage(upload.error) : remove.error ? errorMessage(remove.error) : null);
  return (
    <div role="group" aria-labelledby={`${id}-label`} className="grid content-start gap-2">
      <p id={`${id}-label`} className="text-sm font-medium">
        {label}
      </p>
      <div
        className={cn(
          'flex h-20 items-center justify-center rounded-md border',
          surface === 'dark' ? 'dark bg-background' : 'theme-light bg-background',
        )}
      >
        {url ? (
          <img
            src={url}
            alt={`Current ${label.toLowerCase()}`}
            className="max-h-14 max-w-[80%] object-contain"
          />
        ) : (
          <span className="flex items-center gap-1 text-xs text-muted-foreground">
            <ImageOff className="size-4" aria-hidden />
            Not set
          </span>
        )}
      </div>
      <p className="text-xs text-muted-foreground">{hint}</p>
      <div className="flex flex-wrap gap-2">
        <label className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'cursor-pointer')}>
          <Upload aria-hidden />
          {upload.isPending ? 'Uploading…' : url ? 'Replace' : 'Upload'}
          <input
            type="file"
            accept={accept}
            aria-label={`Upload ${label.toLowerCase()}`}
            className="sr-only"
            disabled={upload.isPending}
            onChange={(event) => {
              const file = event.target.files?.[0];
              event.target.value = '';
              if (!file) return;
              setLocalError(null);
              if (file.size > BRANDING_ASSET_MAX_BYTES) {
                setLocalError(
                  `The file is ${String(Math.ceil(file.size / 1024))} KB; the limit is ${String(BRANDING_ASSET_MAX_BYTES / 1024)} KB.`,
                );
                return;
              }
              upload.mutate({ kind, file });
            }}
          />
        </label>
        {url && (
          <Button
            variant="outline"
            size="sm"
            disabled={remove.isPending}
            onClick={() => {
              remove.mutate(kind);
            }}
          >
            Remove
          </Button>
        )}
      </div>
      <FormError message={error} />
    </div>
  );
}

/** The draft, as it will look: header, buttons, and the sign-in card, in both themes. */
function BrandingPreview({ branding }: { branding: BrandingDto }) {
  const [theme, setTheme] = useState<Theme>('light');
  const style = useMemo(() => accentVariables(branding) as StyleWithVariables, [branding]);
  return (
    <section aria-labelledby="preview-heading" className="grid gap-3 xl:sticky xl:top-4">
      <div className="flex items-center justify-between gap-2">
        <h2 id="preview-heading" className="text-lg font-semibold">
          Preview
        </h2>
        <div role="group" aria-label="Preview theme" className="flex gap-1">
          {(['light', 'dark'] as const).map((value) => (
            <Button
              key={value}
              size="sm"
              variant={theme === value ? 'default' : 'outline'}
              aria-pressed={theme === value}
              onClick={() => {
                setTheme(value);
              }}
            >
              {value === 'light' ? 'Light' : 'Dark'}
            </Button>
          ))}
        </div>
      </div>
      {/* Scoped variables: the preview never changes the rest of the page. */}
      <div
        data-testid="branding-preview"
        className={cn(
          'overflow-hidden rounded-lg border bg-background text-foreground',
          theme === 'dark' ? 'dark' : 'theme-light',
        )}
        style={style}
      >
        <div className="flex h-12 items-center gap-3 border-b px-3">
          <BrandMark branding={branding} theme={theme} />
          <span
            className="min-w-0 truncate font-semibold tracking-tight"
            title={branding.productName}
          >
            {branding.productName}
          </span>
          <span className="ml-2 shrink-0 rounded-md bg-accent px-2 py-1 text-xs font-medium shadow-[inset_0_-2px_0_var(--primary)]">
            Overview
          </span>
          <span className="shrink-0 px-2 py-1 text-xs text-muted-foreground">Findings</span>
        </div>
        <div className="grid gap-4 p-4">
          {branding.tagline && (
            <p className="text-sm text-muted-foreground [overflow-wrap:anywhere]">
              {branding.tagline}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <span className={buttonVariants({ size: 'sm' })}>Primary action</span>
            <span className={buttonVariants({ size: 'sm', variant: 'outline' })}>Secondary</span>
            <span className="h-8 rounded-md border px-3 text-sm leading-8 ring-[3px] ring-ring/50">
              Focused field
            </span>
          </div>
          <div className="mx-auto grid w-full max-w-sm gap-3 rounded-lg border bg-card p-5 text-card-foreground">
            <BrandHeading branding={branding} theme={theme} />
            <div className="grid gap-1">
              <p className="text-base font-semibold">Sign in</p>
              {branding.tagline && (
                <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
                  {branding.tagline}
                </p>
              )}
            </div>
            {branding.loginMessage && (
              <p className="max-h-32 overflow-y-auto rounded-md border bg-muted/40 p-2 text-xs whitespace-pre-line text-muted-foreground [overflow-wrap:anywhere]">
                {branding.loginMessage}
              </p>
            )}
            <span className={cn(buttonVariants({ size: 'sm' }), 'w-full')}>Sign in</span>
          </div>
        </div>
        {footerTextOf(branding) && (
          <p
            data-testid="preview-footer"
            className="border-t px-3 py-2 text-center text-xs text-muted-foreground [overflow-wrap:anywhere]"
          >
            {footerTextOf(branding)}
          </p>
        )}
      </div>
    </section>
  );
}
