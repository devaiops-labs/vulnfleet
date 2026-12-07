import { z } from 'zod';
import { BRAND } from '../brand.js';

/**
 * Branding: product name, tagline, accent color, default theme, a sign-in message, and
 * logo/favicon images. Stored once (a singleton), editable by platform admins, and served
 * publicly so the sign-in page shows it. Every field falls back to the built-in default.
 */

export const THEME_PREFERENCES = ['system', 'light', 'dark'] as const;
export const themePreferenceSchema = z.enum(THEME_PREFERENCES);
export type ThemePreference = z.infer<typeof themePreferenceSchema>;

export const BRANDING_ASSET_KINDS = ['logo-light', 'logo-dark', 'favicon'] as const;
export const brandingAssetKindSchema = z.enum(BRANDING_ASSET_KINDS);
export type BrandingAssetKind = z.infer<typeof brandingAssetKindSchema>;

export const BRANDING_ASSET_MAX_BYTES = 512 * 1024;
export const BRANDING_ASSET_MAX_PIXELS = 2048;
/** Raster only. SVG can carry scripts and is refused. */
export const BRANDING_ASSET_TYPES: Record<BrandingAssetKind, readonly string[]> = {
  'logo-light': ['image/png', 'image/jpeg', 'image/webp'],
  'logo-dark': ['image/png', 'image/jpeg', 'image/webp'],
  favicon: ['image/png', 'image/x-icon'],
};

/** Backgrounds the accent color must stand out against (the light and dark themes). */
export const LIGHT_BACKGROUND = '#ffffff';
export const DARK_BACKGROUND = '#0a0a0a';
/** WCAG 2.x non-text contrast (buttons, focus rings, active states). */
export const MIN_ACCENT_CONTRAST = 3;

const HEX = /^#[0-9a-f]{6}$/;

function channel(value: number): number {
  const c = value / 255;
  return c <= 0.040_45 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

/** WCAG relative luminance of "#rrggbb". */
export function relativeLuminance(hex: string): number {
  const n = Number.parseInt(hex.slice(1), 16);
  return (
    0.2126 * channel((n >> 16) & 0xff) +
    0.7152 * channel((n >> 8) & 0xff) +
    0.0722 * channel(n & 0xff)
  );
}

/** WCAG contrast ratio between two "#rrggbb" colors, 1 to 21. */
export function contrastRatio(a: string, b: string): number {
  const [hi, lo] = [relativeLuminance(a), relativeLuminance(b)].sort((x, y) => y - x) as [
    number,
    number,
  ];
  return (hi + 0.05) / (lo + 0.05);
}

/** Text color for content on the accent: white or near-black, whichever reads better. */
export function accentForeground(hex: string): string {
  return contrastRatio(hex, '#ffffff') >= contrastRatio(hex, DARK_BACKGROUND)
    ? '#ffffff'
    : DARK_BACKGROUND;
}

/** Problems with an accent color, as messages; empty when it is usable in both themes. */
export function accentContrastIssues(hex: string): string[] {
  const issues: string[] = [];
  const light = contrastRatio(hex, LIGHT_BACKGROUND);
  const dark = contrastRatio(hex, DARK_BACKGROUND);
  if (light < MIN_ACCENT_CONTRAST)
    issues.push(
      `Too light: contrast ${light.toFixed(2)}:1 against the light theme (needs ${String(MIN_ACCENT_CONTRAST)}:1).`,
    );
  if (dark < MIN_ACCENT_CONTRAST)
    issues.push(
      `Too dark: contrast ${dark.toFixed(2)}:1 against the dark theme (needs ${String(MIN_ACCENT_CONTRAST)}:1).`,
    );
  return issues;
}

/** No control characters (line breaks are allowed only where stated). */
const singleLine = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    // eslint-disable-next-line no-control-regex
    .regex(/^[^\u0000-\u001f\u007f]*$/, 'Must be a single line of text');

export const accentColorSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(HEX, 'Must be a color like #2563eb')
  .superRefine((value, context) => {
    for (const message of accentContrastIssues(value))
      context.addIssue({ code: 'custom', message });
  });

export const updateBrandingSchema = z.object({
  productName: singleLine(40).min(1, 'Required'),
  tagline: singleLine(120),
  /** null = the built-in neutral palette. */
  accentColor: accentColorSchema.nullable(),
  defaultTheme: themePreferenceSchema,
  /** Shown on the sign-in page, as plain text. null or '' = none. */
  loginMessage: z
    .string()
    .trim()
    .max(500)
    // eslint-disable-next-line no-control-regex
    .regex(/^[^\u0000-\u0009\u000b-\u001f\u007f]*$/, 'Must be plain text')
    .nullable(),
  /** Footer of every page, as plain text. null or '' = the built-in footer. */
  footerText: singleLine(200).nullable().default(null),
  /** False hides the footer on every page. */
  showFooter: z.boolean().default(true),
});
export type UpdateBrandingInput = z.infer<typeof updateBrandingSchema>;

export const brandingSchema = z.object({
  productName: z.string(),
  tagline: z.string(),
  accentColor: z.string().nullable(),
  /** Text color on the accent (computed); null with the built-in palette. */
  accentForeground: z.string().nullable(),
  defaultTheme: themePreferenceSchema,
  loginMessage: z.string().nullable(),
  /** Custom footer text; null = the built-in footer (defaultFooterText). */
  footerText: z.string().nullable(),
  showFooter: z.boolean(),
  /** Same-origin URLs, versioned by content hash; null when not set. */
  logoLightUrl: z.string().nullable(),
  logoDarkUrl: z.string().nullable(),
  faviconUrl: z.string().nullable(),
  /** False when everything is the built-in default. */
  customized: z.boolean(),
  updatedAt: z.iso.datetime().nullable(),
});
export type BrandingDto = z.infer<typeof brandingSchema>;

export const DEFAULT_BRANDING: Readonly<BrandingDto> = Object.freeze({
  productName: BRAND.name,
  tagline: BRAND.tagline,
  accentColor: null,
  accentForeground: null,
  defaultTheme: 'system',
  loginMessage: null,
  footerText: null,
  showFooter: true,
  logoLightUrl: null,
  logoDarkUrl: null,
  faviconUrl: null,
  customized: false,
  updatedAt: null,
});

/**
 * The built-in footer: that the product is not affiliated with Aqua Security, and "Powered
 * by Vulnfleet" once the installation is renamed.
 */
export function defaultFooterText(productName: string): string {
  const notice = `${BRAND.name} is not affiliated with Aqua Security.`;
  return productName === BRAND.name ? notice : `Powered by ${BRAND.name}. ${notice}`;
}

/** The footer to show, or null when it is hidden. */
export function footerTextOf(
  branding: Pick<BrandingDto, 'productName' | 'footerText' | 'showFooter'>,
): string | null {
  if (!branding.showFooter) return null;
  return branding.footerText ?? defaultFooterText(branding.productName);
}
