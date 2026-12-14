import { Module } from '@nestjs/common';
import { BrandingModule } from '../branding/branding.module.js';
import { SecretsController } from './secrets.controller.js';
import { SecretsRepository } from './secrets.repository.js';
import { SecretsService } from './secrets.service.js';

/** Exposed Secrets area of the portal (docs/adr/0023). */
@Module({
  imports: [BrandingModule],
  controllers: [SecretsController],
  providers: [SecretsRepository, SecretsService],
})
export class SecretsModule {}
