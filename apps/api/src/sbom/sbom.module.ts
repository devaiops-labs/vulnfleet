import { Module } from '@nestjs/common';
import { BrandingModule } from '../branding/branding.module.js';
import { SbomController } from './sbom.controller.js';
import { SbomRepository } from './sbom.repository.js';
import { SbomService } from './sbom.service.js';

/** SBOM area of the portal (docs/adr/0021). */
@Module({
  imports: [BrandingModule],
  controllers: [SbomController],
  providers: [SbomRepository, SbomService],
})
export class SbomModule {}
