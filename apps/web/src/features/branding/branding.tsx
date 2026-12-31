import { useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { useEffect, type CSSProperties } from 'react';
import { brandingSchema, DEFAULT_BRANDING, type BrandingDto } from '@vulnfleet/shared';
import { useTheme } from '@/components/theme-toggle';
import { fetchJson } from '@/lib/api';
import { applyTheme, getStoredTheme, resolveTheme, type Theme } from '@/lib/theme';
import { cn } from '@/lib/utils';

export const BRANDING_KEY = ['branding'] as const;

function useBrandingQuery() {
  return useQuery({
    queryKey: BRANDING_KEY,
    queryFn: ({ signal }) => fetchJson('/api/v1/branding', brandingSchema, { signal }),
    staleTime: 60_000,
    retry: 1,
  });
}

/** Public branding; the built-in defaults until it loads (or if the API is unreachable). */
export function useBranding(): BrandingDto {
  return useBrandingQuery().data ?? DEFAULT_BRANDING;
}

/** False while the first load is in flight, when useBranding() may still change. */
export function useBrandingSettled(): boolean {
  return !useBrandingQuery().isPending;
}

/** CSS variables for the accent color; empty with the built-in palette. */
export function accentVariables(
  branding: Pick<BrandingDto, 'accentColor' | 'accentForeground'>,
): Record<string, string> {
  if (!branding.accentColor || !branding.accentForeground) return {};
  return {
    '--primary': branding.accentColor,
    '--primary-foreground': branding.accentForeground,
    '--ring': branding.accentColor,
  };
}

const ACCENT_PROPERTIES = ['--primary', '--primary-foreground', '--ring'];
const DEFAULT_FAVICON = '/favicon.svg';

/**
 * Applies the branding to the document: accent CSS variables (set through the CSSOM, which
 * the style-src 'self' CSP allows), the window title, the favicon, and, unless the user
 * picked a theme with the toggle, the default theme.
 */
export function BrandingEffects() {
  const branding = useBranding();

  useEffect(() => {
    const style = document.documentElement.style;
    const variables = accentVariables(branding);
    for (const property of ACCENT_PROPERTIES) {
      const value = variables[property];
      if (value) style.setProperty(property, value);
      else style.removeProperty(property);
    }
  }, [branding]);

  useEffect(() => {
    document.title = branding.productName;
    const description = document.querySelector('meta[name="description"]');
    description?.setAttribute('content', branding.tagline);
  }, [branding.productName, branding.tagline]);

  useEffect(() => {
    let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (!link) {
      link = document.createElement('link');
      link.rel = 'icon';
      document.head.append(link);
    }
    link.href = branding.faviconUrl ?? DEFAULT_FAVICON;
    if (branding.faviconUrl) link.removeAttribute('type');
    else link.type = 'image/svg+xml';
  }, [branding.faviconUrl]);

  useEffect(() => {
    if (getStoredTheme() === null) applyTheme(resolveTheme(branding.defaultTheme));
  }, [branding.defaultTheme]);

  return null;
}

/** The logo for a theme: its own image, else the other theme's, else the built-in mark. */
export function logoFor(
  branding: Pick<BrandingDto, 'logoLightUrl' | 'logoDarkUrl'>,
  theme: Theme,
): string | null {
  return theme === 'dark'
    ? (branding.logoDarkUrl ?? branding.logoLightUrl)
    : (branding.logoLightUrl ?? branding.logoDarkUrl);
}

/** Logo (decorative: the product name is always next to it) or the built-in shield. */
export function BrandMark({
  branding,
  theme,
  className,
}: {
  branding: Pick<BrandingDto, 'logoLightUrl' | 'logoDarkUrl'>;
  theme?: Theme;
  className?: string;
}) {
  const current = useTheme();
  const src = logoFor(branding, theme ?? current);
  if (!src) return <ShieldCheck className={cn('size-5 shrink-0', className)} aria-hidden />;
  return (
    <img
      src={src}
      alt=""
      data-testid="brand-logo"
      className={cn('h-6 w-auto max-w-40 shrink-0 object-contain', className)}
    />
  );
}

/**
 * Logo and product name for cards (sign-in, preview). A logo sits above the name, up to
 * the card's width, so wide logos and long names never squeeze each other; without a logo,
 * the built-in mark stays next to the name.
 */
export function BrandHeading({
  branding,
  theme,
}: {
  branding: Pick<BrandingDto, 'logoLightUrl' | 'logoDarkUrl' | 'productName'>;
  theme?: Theme;
}) {
  const current = useTheme();
  const hasLogo = logoFor(branding, theme ?? current) !== null;
  return (
    <div
      className={cn('flex min-w-0 gap-2', hasLogo ? 'flex-col items-start gap-3' : 'items-center')}
    >
      <BrandMark
        branding={branding}
        {...(theme ? { theme } : {})}
        className={hasLogo ? 'h-auto max-h-14 max-w-full' : ''}
      />
      <span className="text-lg leading-tight font-semibold tracking-tight [overflow-wrap:anywhere]">
        {branding.productName}
      </span>
    </div>
  );
}

export type StyleWithVariables = CSSProperties & Record<`--${string}`, string>;
