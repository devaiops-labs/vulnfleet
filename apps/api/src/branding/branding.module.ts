import { Module } from '@nestjs/common';
import { AdminBrandingController, BrandingController } from './branding.controller.js';
import { BrandingRepository } from './branding.repository.js';
import { BrandingService } from './branding.service.js';

@Module({
  controllers: [BrandingController, AdminBrandingController],
  providers: [BrandingRepository, BrandingService],
})
export class BrandingModule {}
