import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Post,
  Put,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import {
  ApiBody,
  ApiHeader,
  ApiOperation,
  ApiProduces,
  ApiResponse,
  ApiTags,
} from '@nestjs/swagger';
import type { Request, Response } from 'express';
import {
  adminEmailSettingsSchema,
  emailStatusSchema,
  emailTestResultSchema,
  findingsReportQuerySchema,
  findingsReportResultSchema,
  sendFindingsReportSchema,
  testEmailSettingsSchema,
  updateEmailSettingsSchema,
  type AdminEmailSettingsDto,
  type EmailStatusDto,
  type EmailTestResultDto,
  type FindingsReportQuery,
  type FindingsReportResultDto,
  type SendFindingsReportInput,
  type TestEmailSettingsInput,
  type UpdateEmailSettingsInput,
} from '@vulnfleet/shared';
import { AllowApiToken, CurrentPrincipal, PlatformAdminOnly } from '../auth/auth.decorators.js';
import type { Principal } from '../auth/principal.js';
import { sendPdf } from '../common/pdf.js';
import { openApiSchema, zod } from '../common/zod-validation.js';
import { EmailSettingsService } from './email-settings.service.js';
import { FindingsReportService } from './findings-report.service.js';

const CSRF = { name: 'X-Vulnfleet-CSRF', description: 'Must be "1"', required: true };

/** For every signed-in user: whether reports can be emailed, and emailing one. */
@ApiTags('email')
@Controller()
export class EmailController {
  constructor(
    @Inject(EmailSettingsService) private readonly settings: EmailSettingsService,
    @Inject(FindingsReportService) private readonly reports: FindingsReportService,
  ) {}

  @Get('settings/email')
  @ApiOperation({ summary: 'Whether reports can be emailed, and to which domains' })
  @ApiResponse({ status: 200, schema: openApiSchema(emailStatusSchema) })
  status(): Promise<EmailStatusDto> {
    return this.settings.status();
  }

  @Post('findings/email')
  @ApiOperation({
    summary: 'Email the findings of one namespace of one cluster, filtered, as a CSV attachment',
  })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(sendFindingsReportSchema, 'input') })
  @ApiResponse({ status: 201, schema: openApiSchema(findingsReportResultSchema) })
  @ApiResponse({ status: 404, description: 'The cluster or namespace is not in scope' })
  @ApiResponse({ status: 409, description: 'Email is not configured' })
  @ApiResponse({ status: 422, description: 'Recipient not allowed, or the report is too large' })
  @ApiResponse({ status: 429, description: 'Too many reports in the last hour' })
  @ApiResponse({ status: 502, description: 'The SMTP server refused the message' })
  send(
    @Body(zod(sendFindingsReportSchema)) body: SendFindingsReportInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<FindingsReportResultDto> {
    return this.reports.sendReport(body, { principal, request });
  }

  @AllowApiToken()
  @Get('findings/report.pdf')
  @ApiOperation({
    summary: 'The findings report of one namespace of one cluster, filtered, as a PDF',
  })
  @ApiProduces('application/pdf')
  @ApiResponse({ status: 404, description: 'The cluster or namespace is not in scope' })
  @ApiResponse({ status: 422, description: 'More findings than EXPORT_MAX_ROWS' })
  async pdf(
    @Query(zod(findingsReportQuerySchema)) query: FindingsReportQuery,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
    @Res() response: Response,
  ): Promise<void> {
    const { filename, pdf } = await this.reports.pdfReport(query, { principal, request });
    sendPdf(response, filename, pdf);
  }
}

@ApiTags('admin: settings')
@PlatformAdminOnly()
@Controller('admin/settings/email')
export class AdminEmailController {
  constructor(@Inject(EmailSettingsService) private readonly settings: EmailSettingsService) {}

  @Get()
  @ApiOperation({ summary: 'Outgoing email (SMTP) settings, without the password' })
  @ApiResponse({ status: 200, schema: openApiSchema(adminEmailSettingsSchema) })
  get(): Promise<AdminEmailSettingsDto> {
    return this.settings.adminView();
  }

  @Put()
  @ApiOperation({ summary: 'Save the outgoing email (SMTP) settings' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(updateEmailSettingsSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(adminEmailSettingsSchema) })
  update(
    @Body(zod(updateEmailSettingsSchema)) body: UpdateEmailSettingsInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<AdminEmailSettingsDto> {
    return this.settings.update(body, { principal, request });
  }

  @Delete()
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Remove the outgoing email settings: reports can no longer be emailed' })
  @ApiHeader(CSRF)
  remove(@CurrentPrincipal() principal: Principal, @Req() request: Request): Promise<void> {
    return this.settings.remove({ principal, request });
  }

  @Post('test')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Send a test message with the values in the form' })
  @ApiHeader(CSRF)
  @ApiBody({ schema: openApiSchema(testEmailSettingsSchema, 'input') })
  @ApiResponse({ status: 200, schema: openApiSchema(emailTestResultSchema) })
  test(
    @Body(zod(testEmailSettingsSchema)) body: TestEmailSettingsInput,
    @CurrentPrincipal() principal: Principal,
    @Req() request: Request,
  ): Promise<EmailTestResultDto> {
    return this.settings.test(body, { principal, request });
  }
}
