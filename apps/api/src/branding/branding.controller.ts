import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Param,
  Post,
  Put,
  Req,
  Res,
} from '@nestjs/common';
import { ApiBody, ApiHeader, ApiOperation, ApiResponse, ApiTags } from '@nestjs/swagger';
import type { Request, Response } from 'express';
import {
  brandingSchema,
  updateBrandingSchema,
  type BrandingDto,
  type UpdateBrandingInput,
} from '@vulnfleet/shared';
import { CurrentPrincipal, PlatformAdminOnly, Public } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { BrandingService, parseAssetKind } from './branding.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

/** Public: the sign-in page and the app shell need the branding before anyone signs in. */
@ApiTags('branding')
@Public()
@Controller('branding')
export class BrandingController {
  constructor(@Inject(BrandingService) private readonly branding: BrandingService) {}

  @Get()
  @ApiOperation({ summary: 'Effective branding (product name, colors, images)' })
  @ApiResponse({ status: 200, schema: openApiSchema(brandingSchema) })
  async get(@Res({ passthrough: true }) response: Response): Promise<BrandingDto> {
    response.setHeader('Cache-Control', 'no-cache');
    return this.branding.get();
  }

  @Get('assets/:kind')
  @ApiOperation({ summary: 'A logo or favicon image' })
  async asset(
    @Param('kind') kindParam: string,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const asset = await this.branding.asset(parseAssetKind(kindParam));
    const etag = `"${asset.sha256}"`;
    response.setHeader('ETag', etag);
    // URLs carry the content hash (?v=), so a short max-age plus revalidation is safe.
    response.setHeader('Cache-Control', 'public, max-age=300, must-revalidate');
    // The bytes were type-checked on upload; still, never sniff and never run anything.
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    response.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    response.setHeader('Content-Disposition', `inline; filename="${asset.kind}"`);
    if (request.headers['if-none-match'] === etag) {
      response.status(304).end();
      return;
    }
    response.setHeader('Content-Type', asset.contentType);
    response.status(200).end(Buffer.from(asset.data));
  }
}

@ApiTags('admin: branding')
@PlatformAdminOnly()
@Controller('admin/branding')
export class AdminBrandingController {
  constructor(@Inject(BrandingService) private readonly branding: BrandingService) {}

  @Get()
  @ApiOperation({ summary: 'Current branding (same as the public endpoint)' })
  @ApiResponse({ status: 200, schema: openApiSchema(brandingSchema) })
  get(): Promise<BrandingDto> {
    return this.branding.get();
  }

  @Put()
  @ApiOperation({
    summary: 'Change the product name, tagline, accent color, theme, or sign-in message',
  })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateBrandingSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(brandingSchema) })
  update(
    @Body(zod(updateBrandingSchema)) body: UpdateBrandingInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<BrandingDto> {
    return this.branding.update(body, { principal, request });
  }

  @Put('assets/:kind')
  @ApiOperation({
    summary: 'Upload a logo (PNG, JPEG, WebP) or favicon (PNG, ICO): the raw bytes as the body',
  })
  @ApiHeader(CSRF)
  @ApiResponse({ status: 200, schema: openApiSchema(brandingSchema) })
  upload(
    @Param('kind') kind: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<BrandingDto> {
    return this.branding.uploadAsset(parseAssetKind(kind), request.body, { principal, request });
  }

  @Delete('assets/:kind')
  @ApiOperation({ summary: 'Remove a logo or the favicon' })
  @ApiHeader(CSRF)
  @ApiResponse({ status: 200, schema: openApiSchema(brandingSchema) })
  remove(
    @Param('kind') kind: string,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<BrandingDto> {
    return this.branding.removeAsset(parseAssetKind(kind), { principal, request });
  }

  @Post('reset')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Back to the built-in branding (settings and images)' })
  @ApiHeader(CSRF)
  @ApiResponse({ status: 200, schema: openApiSchema(brandingSchema) })
  reset(@CurrentPrincipal() principal: Principal, @Req() request: Request): Promise<BrandingDto> {
    return this.branding.reset({ principal, request });
  }
}
