import { Inject, Injectable } from '@nestjs/common';
import type { BrandingAssetKind } from '@vulnfleet/shared';
import type { Branding, BrandingAsset } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export type BrandingFields = Pick<
  Branding,
  | 'productName'
  | 'tagline'
  | 'accentColor'
  | 'defaultTheme'
  | 'loginMessage'
  | 'footerText'
  | 'showFooter'
>;
export type AssetMeta = Omit<BrandingAsset, 'data'>;

const SINGLETON = 1;

@Injectable()
export class BrandingRepository {
  constructor(@Inject(PrismaService) private readonly prisma: PrismaService) {}

  get(): Promise<Branding | null> {
    return this.prisma.branding.findUnique({ where: { id: SINGLETON } });
  }

  save(fields: BrandingFields, updatedById: string | null): Promise<Branding> {
    return this.prisma.branding.upsert({
      where: { id: SINGLETON },
      create: { id: SINGLETON, ...fields, updatedById },
      update: { ...fields, updatedById },
    });
  }

  /** Metadata of every stored image, without the bytes. */
  assets(): Promise<AssetMeta[]> {
    return this.prisma.brandingAsset.findMany({
      omit: { data: true },
      orderBy: { kind: 'asc' },
    });
  }

  asset(kind: BrandingAssetKind): Promise<BrandingAsset | null> {
    return this.prisma.brandingAsset.findUnique({ where: { kind } });
  }

  saveAsset(asset: Omit<BrandingAsset, 'updatedAt'>): Promise<AssetMeta> {
    const { kind, ...rest } = asset;
    return this.prisma.brandingAsset.upsert({
      where: { kind },
      create: asset,
      update: rest,
      omit: { data: true },
    });
  }

  async deleteAsset(kind: BrandingAssetKind): Promise<boolean> {
    const result = await this.prisma.brandingAsset.deleteMany({ where: { kind } });
    return result.count > 0;
  }

  /** Back to the built-in defaults: the settings row and every image. */
  async reset(): Promise<void> {
    await this.prisma.$transaction([
      this.prisma.branding.deleteMany({}),
      this.prisma.brandingAsset.deleteMany({}),
    ]);
  }
}
