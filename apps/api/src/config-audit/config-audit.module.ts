import { Module } from '@nestjs/common';
import { BrandingModule } from '../branding/branding.module.js';
import { ConfigAuditController } from './config-audit.controller.js';
import { ConfigAuditRepository } from './config-audit.repository.js';
import { ConfigAuditService } from './config-audit.service.js';

/** Config Audit area of the portal (docs/adr/0024). */
@Module({
  imports: [BrandingModule],
  controllers: [ConfigAuditController],
  providers: [ConfigAuditRepository, ConfigAuditService],
})
export class ConfigAuditModule {}
