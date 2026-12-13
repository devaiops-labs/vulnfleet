import { createHash } from 'node:crypto';
import {
  Inject,
  Injectable,
  NotFoundException,
  PayloadTooLargeException,
  UnsupportedMediaTypeException,
} from '@nestjs/common';
import {
  accentForeground,
  BRAND,
  BRANDING_ASSET_KINDS,
  BRANDING_ASSET_MAX_BYTES,
  BRANDING_ASSET_MAX_PIXELS,
  BRANDING_ASSET_TYPES,
  brandingAssetKindSchema,
  brandingSchema,
  themePreferenceSchema,
  type BrandingAssetKind,
  type BrandingDto,
  type UpdateBrandingInput,
} from '@vulnfleet/shared';
import type { Request } from 'express';
import type { Principal } from '../auth/principal.js';
import { AuditService } from '../audit/audit.service.js';
import type { BrandingAsset } from '../generated/prisma/client.js';
import { BrandingRepository, type BrandingFields } from './branding.repository.js';
import { sniffImage } from './image-sniff.js';

interface Context {
  principal: Principal;
  request: Request;
}

const ASSET_URL_KEY: Record<BrandingAssetKind, 'logoLightUrl' | 'logoDarkUrl' | 'faviconUrl'> = {
  'logo-light': 'logoLightUrl',
  'logo-dark': 'logoDarkUrl',
  favicon: 'faviconUrl',
};

/** The kind from a route parameter; 404 for anything else (no enumeration of internals). */
export function parseAssetKind(value: string): BrandingAssetKind {
  const parsed = brandingAssetKindSchema.safeParse(value);
  if (!parsed.success) throw new NotFoundException('Unknown branding image');
  return parsed.data;
}

/** Values equal to the built-in default are stored as null, so "customized" stays truthful. */
function toFields(input: UpdateBrandingInput): BrandingFields {
  return {
    productName: input.productName === BRAND.name ? null : input.productName,
    tagline: input.tagline === BRAND.tagline ? null : input.tagline,
    accentColor: input.accentColor,
    defaultTheme: input.defaultTheme === 'system' ? null : input.defaultTheme,
    loginMessage:
      input.loginMessage === null || input.loginMessage === '' ? null : input.loginMessage,
    footerText: input.footerText === null || input.footerText === '' ? null : input.footerText,
    showFooter: input.showFooter,
  };
}

@Injectable()
export class BrandingService {
  constructor(
    @Inject(BrandingRepository) private readonly repository: BrandingRepository,
    @Inject(AuditService) private readonly audit: AuditService,
  ) {}

  /** Effective branding (defaults filled in), safe to serve without authentication. */
  async get(): Promise<BrandingDto> {
    const [row, assets] = await Promise.all([this.repository.get(), this.repository.assets()]);
    const theme = themePreferenceSchema.safeParse(row?.defaultTheme);
    const urls = { logoLightUrl: null, logoDarkUrl: null, faviconUrl: null } as Record<
      'logoLightUrl' | 'logoDarkUrl' | 'faviconUrl',
      string | null
    >;
    for (const asset of assets) {
      const kind = brandingAssetKindSchema.safeParse(asset.kind);
      if (kind.success) {
        // Content-addressed: a new image gets a new URL, so caches never serve a stale one.
        urls[ASSET_URL_KEY[kind.data]] =
          `/api/v1/branding/assets/${kind.data}?v=${asset.sha256.slice(0, 16)}`;
      }
    }
    const customized =
      assets.length > 0 ||
      (row !== null &&
        (!row.showFooter ||
          [
            row.productName,
            row.tagline,
            row.accentColor,
            row.defaultTheme,
            row.loginMessage,
            row.footerText,
          ].some((value) => value !== null)));
    const updatedAt = [row?.updatedAt, ...assets.map((asset) => asset.updatedAt)]
      .filter((value): value is Date => value instanceof Date)
      .sort((a, b) => b.getTime() - a.getTime())[0];
    return brandingSchema.parse({
      productName: row?.productName ?? BRAND.name,
      tagline: row?.tagline ?? BRAND.tagline,
      accentColor: row?.accentColor ?? null,
      accentForeground: row?.accentColor ? accentForeground(row.accentColor) : null,
      defaultTheme: theme.success ? theme.data : 'system',
      loginMessage: row?.loginMessage ?? null,
      footerText: row?.footerText ?? null,
      showFooter: row?.showFooter ?? true,
      ...urls,
      customized,
      updatedAt: updatedAt?.toISOString() ?? null,
    });
  }

  async update(input: UpdateBrandingInput, context: Context): Promise<BrandingDto> {
    const before = await this.get();
    await this.repository.save(toFields(input), context.principal.userId);
    const after = await this.get();
    const keys = [
      'productName',
      'tagline',
      'accentColor',
      'defaultTheme',
      'loginMessage',
      'footerText',
      'showFooter',
    ] as const;
    const changed = keys.filter((key) => before[key] !== after[key]);
    if (changed.length > 0) {
      await this.audit.record({
        ...context,
        action: 'branding.updated',
        targetType: 'branding',
        details: {
          changed,
          // Short values as they are now; the sign-in message only by length.
          ...Object.fromEntries(
            changed.filter((key) => key !== 'loginMessage').map((key) => [key, after[key]]),
          ),
          ...(changed.includes('loginMessage')
            ? { loginMessageLength: after.loginMessage?.length ?? 0 }
            : {}),
        },
      });
    }
    return after;
  }

  async uploadAsset(
    kind: BrandingAssetKind,
    body: unknown,
    context: Context,
  ): Promise<BrandingDto> {
    const data = Buffer.isBuffer(body) ? body : Buffer.alloc(0);
    if (data.length === 0)
      throw new UnsupportedMediaTypeException('Send the image bytes as the request body.');
    if (data.length > BRANDING_ASSET_MAX_BYTES) {
      throw new PayloadTooLargeException(
        `The image is ${String(Math.ceil(data.length / 1024))} KB; the limit is ${String(BRANDING_ASSET_MAX_BYTES / 1024)} KB.`,
      );
    }
    const sniffed = sniffImage(data, BRANDING_ASSET_TYPES[kind], BRANDING_ASSET_MAX_PIXELS);
    if (!sniffed.ok) throw new UnsupportedMediaTypeException(sniffed.reason);
    const sha256 = createHash('sha256').update(data).digest('hex');
    await this.repository.saveAsset({
      kind,
      contentType: sniffed.image.contentType,
      data: new Uint8Array(data),
      sha256,
      byteSize: data.length,
      width: sniffed.image.width,
      height: sniffed.image.height,
      updatedById: context.principal.userId,
    });
    await this.audit.record({
      ...context,
      action: 'branding.asset_uploaded',
      targetType: 'branding',
      targetId: kind,
      details: {
        kind,
        contentType: sniffed.image.contentType,
        bytes: data.length,
        width: sniffed.image.width,
        height: sniffed.image.height,
        sha256,
      },
    });
    return this.get();
  }

  async removeAsset(kind: BrandingAssetKind, context: Context): Promise<BrandingDto> {
    if (await this.repository.deleteAsset(kind)) {
      await this.audit.record({
        ...context,
        action: 'branding.asset_removed',
        targetType: 'branding',
        targetId: kind,
        details: { kind },
      });
    }
    return this.get();
  }

  async reset(context: Context): Promise<BrandingDto> {
    const before = await this.get();
    await this.repository.reset();
    if (before.customized) {
      await this.audit.record({
        ...context,
        action: 'branding.reset',
        targetType: 'branding',
        details: { kinds: BRANDING_ASSET_KINDS.filter((kind) => before[ASSET_URL_KEY[kind]]) },
      });
    }
    return this.get();
  }

  /**
   * The logo for reports, PDF and email (docs/adr/0022): the light-theme logo (paper is
   * white), else the dark one. Only PNG and JPEG, which PDF can embed and every email client
   * shows; null otherwise (WebP, none), and the report uses the built-in mark.
   */
  async pdfLogo(): Promise<{ data: Buffer; contentType: 'image/png' | 'image/jpeg' } | null> {
    for (const kind of ['logo-light', 'logo-dark'] as const) {
      const asset = await this.repository.asset(kind);
      if (asset && (asset.contentType === 'image/png' || asset.contentType === 'image/jpeg')) {
        return { data: Buffer.from(asset.data), contentType: asset.contentType };
      }
    }
    return null;
  }

  /** The stored image, or 404. */
  async asset(kind: BrandingAssetKind): Promise<BrandingAsset> {
    const asset = await this.repository.asset(kind);
    if (!asset) throw new NotFoundException('No image of this kind');
    return asset;
  }
}
