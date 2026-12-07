import { Module } from '@nestjs/common';
import { BrandingModule } from '../branding/branding.module.js';
import { DashboardModule } from '../dashboard/dashboard.module.js';
import { EmailSettingsService } from './email-settings.service.js';
import { AdminEmailController, EmailController } from './email.controller.js';
import { EmailRepository } from './email.repository.js';
import { FindingsReportService } from './findings-report.service.js';
import { MAIL_SENDER, sendWithSmtp } from './mailer.js';

/** Outgoing email (docs/adr/0019): SMTP settings and findings reports sent by email. */
@Module({
  imports: [DashboardModule, BrandingModule],
  controllers: [EmailController, AdminEmailController],
  providers: [
    EmailRepository,
    EmailSettingsService,
    FindingsReportService,
    { provide: MAIL_SENDER, useValue: sendWithSmtp },
  ],
})
export class EmailModule {}
