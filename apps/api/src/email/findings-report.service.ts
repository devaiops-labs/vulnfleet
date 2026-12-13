import {
  BadGatewayException,
  ConflictException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  Logger,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import type { Request } from 'express';
import {
  recipientAllowed,
  type FindingExportQuery,
  type FindingsReportQuery,
  type FindingsReportResultDto,
  type SendFindingsReportInput,
  type Severity,
} from '@vulnfleet/shared';
import { AccessScopeService } from '../access/access-scope.service.js';
import { AuditService } from '../audit/audit.service.js';
import type { Principal } from '../auth/principal.js';
import { BrandingService } from '../branding/branding.service.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { FINDING_CSV_HEADER, findingCsvRow } from '../dashboard/csv.js';
import { DashboardService, toFindingDto } from '../dashboard/dashboard.service.js';
import { EmailSettingsService } from './email-settings.service.js';
import { EmailRepository } from './email.repository.js';
import {
  MostSevere,
  TopCounter,
  renderReportHtml,
  renderReportText,
  REPORT_TABLE_MAX_ROWS,
  SEVERITY_LABEL,
  type FindingsReportContent,
} from './findings-report-template.js';
import { renderFindingsReportPdf } from './findings-report-pdf.js';
import { describeMailError, MAIL_SENDER, type MailSender } from './mailer.js';

const HOUR_MS = 3_600_000;

interface Context {
  principal: Principal;
  request?: Request;
}

/**
 * Emails the findings of one namespace of one cluster, filtered like the Findings page, as
 * a CSV attachment (docs/adr/0019). The data goes through AccessScope like the CSV export:
 * a namespace outside the caller's scope is not found. Sizes and the number of reports per
 * user and hour are capped, recipients can be restricted to domains, and every report is
 * audited.
 */
@Injectable()
export class FindingsReportService {
  private readonly logger = new Logger(FindingsReportService.name);

  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(AccessScopeService) private readonly access: AccessScopeService,
    @Inject(DashboardService) private readonly dashboard: DashboardService,
    @Inject(EmailSettingsService) private readonly email: EmailSettingsService,
    @Inject(EmailRepository) private readonly repository: EmailRepository,
    @Inject(BrandingService) private readonly branding: BrandingService,
    @Inject(AuditService) private readonly audit: AuditService,
    @Inject(MAIL_SENDER) private readonly mail: MailSender,
  ) {}

  async sendReport(
    input: SendFindingsReportInput,
    context: Context,
    now = new Date(),
  ): Promise<FindingsReportResultDto> {
    const { to, note, ...filters } = input;
    const query: FindingsReportQuery = filters;
    const active = await this.email.active();
    if (!active) throw new ConflictException('Email is not configured: ask a platform admin');
    if (!recipientAllowed(to, active.allowedDomains)) {
      throw new UnprocessableEntityException(
        `Reports can only be sent to ${active.allowedDomains.join(', ')}`,
      );
    }
    const sent = await this.repository.countReportsSince(
      context.principal,
      new Date(now.getTime() - HOUR_MS),
    );
    if (sent >= this.env.EMAIL_REPORTS_PER_HOUR) {
      throw new HttpException(
        `You can email up to ${String(this.env.EMAIL_REPORTS_PER_HOUR)} reports per hour. Try again later.`,
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    const report = await this.collect(query, context.principal, {
      maxRows: this.env.EMAIL_REPORT_MAX_ROWS,
      maxBytes: this.env.EMAIL_REPORT_MAX_BYTES,
      csv: true,
      now,
    });
    const { cluster, rows, bytes, parts, day } = report;
    // The namespace is the project: the cluster is not part of the names.
    const filename = `vulnfleet-findings-${query.namespace}-${day}.csv`;
    const logo = await this.branding.pdfLogo();
    const logoCid = logo ? 'report-logo@vulnfleet' : null;
    const content: FindingsReportContent = {
      ...report.content,
      note,
      attachmentName: filename,
      logoCid,
    };
    const details = {
      to,
      clusterId: query.clusterId,
      cluster: cluster.name,
      namespace: query.namespace,
      filters: query,
      rows,
      attachmentBytes: bytes,
    };
    try {
      await this.mail(active.connection, {
        from: active.from,
        to,
        subject: `Vulnerability report: ${query.namespace} (${day})`,
        text: renderReportText(content),
        html: renderReportHtml(content),
        attachments: [
          { filename, content: parts.join(''), contentType: 'text/csv; charset=utf-8' },
          // The Branding logo, shown inline by its content id (no remote image to load).
          ...(logo && logoCid
            ? [
                {
                  filename: `logo.${logo.contentType === 'image/jpeg' ? 'jpg' : 'png'}`,
                  content: logo.data,
                  contentType: logo.contentType,
                  cid: logoCid,
                },
              ]
            : []),
        ],
      });
    } catch (error) {
      const reason = describeMailError(error);
      this.logger.warn({ reason }, 'Findings report could not be emailed');
      await this.audit.record({
        ...context,
        action: 'report.emailed',
        targetType: 'findings',
        details: { ...details, ok: false, error: reason },
      });
      // 5xx responses carry no detail: the reason is in the log and the audit record.
      throw new BadGatewayException('The email could not be sent');
    }
    await this.audit.record({
      ...context,
      action: 'report.emailed',
      targetType: 'findings',
      details: { ...details, ok: true },
    });
    return { to, rows, attachmentBytes: bytes };
  }

  /**
   * The same report as a PDF (docs/adr/0022), for any signed-in user, without email: the
   * totals and the most severe findings. No CSV is built, so only EXPORT_MAX_ROWS applies.
   * Audited as report.downloaded.
   */
  async pdfReport(
    query: FindingsReportQuery,
    context: Context,
    now = new Date(),
  ): Promise<{ filename: string; pdf: Buffer }> {
    const report = await this.collect(query, context.principal, {
      maxRows: this.env.EXPORT_MAX_ROWS,
      csv: false,
      now,
    });
    const pdf = await renderFindingsReportPdf(
      { ...report.content, note: null, attachmentName: null },
      await this.branding.pdfLogo(),
    );
    const filename = `vulnfleet-findings-${query.namespace}-${report.day}.pdf`;
    await this.audit.record({
      ...context,
      action: 'report.downloaded',
      targetType: 'findings',
      details: {
        format: 'pdf',
        clusterId: query.clusterId,
        cluster: report.cluster.name,
        namespace: query.namespace,
        filters: query,
        rows: report.rows,
        bytes: pdf.length,
      },
    });
    return { filename, pdf };
  }

  /**
   * Reads the findings of the report through AccessScope: the totals, the most severe ones,
   * and, for email, the CSV attachment. A cluster or namespace outside the scope is 404.
   */
  private async collect(
    query: FindingsReportQuery,
    principal: Principal,
    options: { maxRows: number; maxBytes?: number; csv: boolean; now: Date },
  ) {
    const scope = await this.access.resolve(principal);
    const filterOptions = await this.dashboard.filterOptions(scope);
    const cluster = filterOptions.clusters.find((entry) => entry.id === query.clusterId);
    const visible = filterOptions.namespaces.some(
      (entry) => entry.clusterId === query.clusterId && entry.namespace === query.namespace,
    );
    if (!cluster || !visible) throw new NotFoundException('Cluster or namespace not found');

    const batches = await this.dashboard.exportFindings(
      scope,
      query,
      options.maxRows,
      'The report',
    );
    const parts = options.csv ? [FINDING_CSV_HEADER] : [];
    let bytes = options.csv ? Buffer.byteLength(FINDING_CSV_HEADER) : 0;
    let rows = 0;
    let fixable = 0;
    const bySeverity: Record<Severity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      UNKNOWN: 0,
    };
    const unique = new Set<string>();
    const top = new MostSevere(REPORT_TABLE_MAX_ROWS);
    const images = new TopCounter();
    const packages = new TopCounter();
    for await (const batch of batches) {
      for (const row of batch) {
        const finding = toFindingDto(row);
        if (options.csv) {
          const line = findingCsvRow(finding);
          bytes += Buffer.byteLength(line);
          if (options.maxBytes !== undefined && bytes > options.maxBytes) {
            throw new UnprocessableEntityException(
              `The report is larger than ${formatBytes(options.maxBytes)}. Narrow the filters.`,
            );
          }
          parts.push(line);
        }
        rows += 1;
        bySeverity[finding.severity] += 1;
        if (finding.hasFix) fixable += 1;
        unique.add(finding.vulnerabilityId);
        top.add(finding);
        images.add(finding.image);
        packages.add(
          finding.packageEcosystem
            ? `${finding.packageName} (${finding.packageEcosystem})`
            : finding.packageName,
        );
      }
    }

    const [brand, counted] = await Promise.all([
      this.branding.get(),
      this.repository.countedSeverities(),
    ]);
    const day = options.now.toISOString().slice(0, 10);
    const content: Omit<FindingsReportContent, 'note' | 'attachmentName'> = {
      productName: brand.productName,
      tagline: brand.tagline,
      accentColor: brand.accentColor,
      accentForeground: brand.accentForeground,
      clusterName: cluster.name,
      clusterDisplayName: cluster.displayName,
      namespace: query.namespace,
      filters: describeFilters(query),
      generatedAt: options.now,
      sender: principal.label,
      totals: { occurrences: rows, unique: unique.size, fixable, bySeverity },
      severities:
        query.severity && query.severity.length > 0
          ? counted.filter((severity) => query.severity?.includes(severity))
          : counted,
      top: top.list,
      topImages: images.top(),
      topPackages: packages.top(),
      portalUrl: this.env.PUBLIC_URL ?? null,
    };
    return { cluster, rows, bytes, parts, day, content };
  }
}

function describeFilters(query: FindingExportQuery): string[] {
  const filters: string[] = [];
  if (query.severity && query.severity.length > 0) {
    filters.push(`Severity: ${query.severity.map((s) => SEVERITY_LABEL[s]).join(', ')}`);
  }
  if (query.fixable !== undefined) filters.push(`Fix available: ${query.fixable ? 'yes' : 'no'}`);
  if (query.q) filters.push(`Search: ${query.q}`);
  if (query.vulnerabilityId) filters.push(`Vulnerability: ${query.vulnerabilityId}`);
  if (query.imageId) filters.push(`Image id: ${query.imageId}`);
  return filters;
}

function formatBytes(bytes: number): string {
  return bytes >= 1_048_576
    ? `${String(Math.round(bytes / 1_048_576))} MB`
    : `${String(Math.round(bytes / 1024))} KB`;
}
