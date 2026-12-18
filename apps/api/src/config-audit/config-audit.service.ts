import { Inject, Injectable, NotFoundException } from '@nestjs/common';
import {
  configAuditFilterOptionsSchema,
  configAuditFindingListSchema,
  configAuditFindingTotalsSchema,
  configAuditOverviewSchema,
  configAuditResourceListSchema,
  configAuditStatusResponseSchema,
  type ConfigAuditFilter,
  type ConfigAuditFilterOptions,
  type ConfigAuditFindingDto,
  type ConfigAuditFindingExportQuery,
  type ConfigAuditFindingListQuery,
  type ConfigAuditFindingTotals,
  type ConfigAuditLocationQuery,
  type ConfigAuditOverview,
  type ConfigAuditReportQuery,
  type ConfigAuditResourceDto,
  type ConfigAuditResourceListQuery,
  type ConfigAuditSeverityCounts,
  type ConfigAuditStatusResponse,
  type Paginated,
} from '@vulnfleet/shared';
import type { AccessScope } from '../access/access-scope.js';
import type { Principal } from '../auth/principal.js';
import { BrandingService } from '../branding/branding.service.js';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { ExportTooLargeError } from '../dashboard/dashboard.service.js';
import {
  renderConfigAuditReportPdf,
  type ConfigAuditReportResource,
} from './config-audit-report-pdf.js';
import {
  ConfigAuditRepository,
  type ConfigAuditFindingRow,
  type ConfigAuditResourceRow,
  type SeverityCountsRow,
} from './config-audit.repository.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function bySeverity(row: SeverityCountsRow | undefined): ConfigAuditSeverityCounts {
  return {
    CRITICAL: row?.critical ?? 0,
    HIGH: row?.high ?? 0,
    MEDIUM: row?.medium ?? 0,
    LOW: row?.low ?? 0,
    UNKNOWN: row?.unknown ?? 0,
  };
}

export function toConfigAuditFindingDto(row: ConfigAuditFindingRow): ConfigAuditFindingDto {
  return {
    id: row.id,
    severity: row.severity,
    checkId: row.checkId,
    title: row.title,
    description: row.description,
    category: row.category,
    messages: row.messages,
    remediation: row.remediation,
    resourceId: row.resourceId,
    clusterId: row.clusterId,
    clusterName: row.clusterName,
    namespace: row.namespace,
    scope: row.scope,
    resourceKind: row.resourceKind,
    resourceName: row.resourceName,
    scannedAt: row.reportUpdatedAt.toISOString(),
  };
}

function toConfigAuditResourceDto(row: ConfigAuditResourceRow): ConfigAuditResourceDto {
  return {
    id: row.id,
    clusterId: row.clusterId,
    clusterName: row.clusterName,
    namespace: row.namespace,
    scope: row.scope,
    resourceKind: row.resourceKind,
    resourceName: row.resourceName,
    failedChecks: row.failedChecks,
    passedChecks: row.passedChecks,
    bySeverity: bySeverity(row),
    scanner: row.scanner,
    scannedAt: row.scannedAt.toISOString(),
  };
}

/** Config Audit area (docs/adr/0024). Every method answers 404 when it is disabled. */
@Injectable()
export class ConfigAuditService {
  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(ConfigAuditRepository) private readonly repository: ConfigAuditRepository,
    @Inject(BrandingService) private readonly branding: BrandingService,
  ) {}

  private assertEnabled(): void {
    if (!this.env.CONFIG_AUDIT_ENABLED) throw new NotFoundException('Config audit is disabled');
  }

  async status(scope: AccessScope): Promise<ConfigAuditStatusResponse> {
    if (!this.env.CONFIG_AUDIT_ENABLED) return { enabled: false, clusters: [] };
    const rows = await this.repository.clusters(scope);
    return configAuditStatusResponseSchema.parse({
      enabled: true,
      clusters: rows.map((row) => ({
        id: row.id,
        name: row.name,
        displayName: row.displayName,
        status: row.configAuditStatus,
        error: row.configAuditError,
        syncedAt: row.configAuditSyncedAt?.toISOString() ?? null,
        reports: row.reports,
      })),
    });
  }

  async overview(
    scope: AccessScope,
    filter: ConfigAuditLocationQuery,
  ): Promise<ConfigAuditOverview> {
    this.assertEnabled();
    const data = await this.repository.overview(scope, filter);
    const totals = data.totals;
    return configAuditOverviewSchema.parse({
      totals: {
        failedChecks: totals?.failedChecks ?? 0,
        checks: totals?.checks ?? 0,
        resources: totals?.resources ?? 0,
        scannedResources: data.scannedResources,
        namespaces: totals?.namespaces ?? 0,
        clusters: totals?.clusters ?? 0,
      },
      bySeverity: bySeverity(totals),
      byKind: data.byKind,
      topChecks: data.topChecks,
      topResources: data.topResources.map((row) => ({
        id: row.id,
        clusterId: row.clusterId,
        clusterName: row.clusterName,
        namespace: row.namespace,
        kind: row.kind,
        name: row.name,
        failedChecks: row.failedChecks,
        bySeverity: bySeverity(row),
      })),
      topNamespaces: data.topNamespaces.map((row) => ({
        clusterId: row.clusterId,
        clusterName: row.clusterName,
        namespace: row.namespace,
        failedChecks: row.failedChecks,
        bySeverity: bySeverity(row),
      })),
    });
  }

  async findings(
    scope: AccessScope,
    query: ConfigAuditFindingListQuery,
  ): Promise<Paginated<ConfigAuditFindingDto>> {
    this.assertEnabled();
    const { rows, total } = await this.repository.listFindings(scope, query);
    return configAuditFindingListSchema.parse({
      items: rows.map(toConfigAuditFindingDto),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  async totals(scope: AccessScope, filter: ConfigAuditFilter): Promise<ConfigAuditFindingTotals> {
    this.assertEnabled();
    const row = await this.repository.totals(scope, filter);
    return configAuditFindingTotalsSchema.parse({
      failedChecks: row?.failedChecks ?? 0,
      checks: row?.checks ?? 0,
      resources: row?.resources ?? 0,
      bySeverity: bySeverity(row),
    });
  }

  async filterOptions(
    scope: AccessScope,
    filter: ConfigAuditLocationQuery,
  ): Promise<ConfigAuditFilterOptions> {
    this.assertEnabled();
    return configAuditFilterOptionsSchema.parse(await this.repository.filterOptions(scope, filter));
  }

  /** Refuses exports above EXPORT_MAX_ROWS before streaming anything. */
  async exportFindings(
    scope: AccessScope,
    query: ConfigAuditFindingExportQuery,
  ): Promise<AsyncGenerator<ConfigAuditFindingRow[]>> {
    this.assertEnabled();
    const total = await this.repository.countFindings(scope, query);
    const max = this.env.EXPORT_MAX_ROWS;
    if (total > max) {
      throw new ExportTooLargeError(
        `The export would have ${String(total)} rows; the limit is ${String(max)}. Narrow the filters.`,
      );
    }
    return this.repository.exportFindings(scope, query);
  }

  async resources(
    scope: AccessScope,
    query: ConfigAuditResourceListQuery,
  ): Promise<Paginated<ConfigAuditResourceDto>> {
    this.assertEnabled();
    const { rows, total } = await this.repository.listResources(scope, query);
    return configAuditResourceListSchema.parse({
      items: rows.map(toConfigAuditResourceDto),
      page: query.page,
      pageSize: query.pageSize,
      total,
    });
  }

  /** One audited resource in scope; 404 otherwise. */
  async resource(scope: AccessScope, id: string): Promise<ConfigAuditResourceDto> {
    this.assertEnabled();
    if (!UUID.test(id)) throw new NotFoundException('Resource not found');
    const { rows } = await this.repository.listResources(scope, {
      page: 1,
      pageSize: 1,
      sort: '-severity',
      resourceId: id,
    });
    const row = rows[0];
    if (!row) throw new NotFoundException('Resource not found');
    return toConfigAuditResourceDto(row);
  }

  /**
   * The config audit of one namespace of one cluster as a PDF (docs/adr/0022,
   * docs/adr/0024): every audited resource and failed check. A cluster outside the scope is
   * 404; more failed checks than EXPORT_MAX_ROWS is 422.
   */
  async reportPdf(
    scope: AccessScope,
    query: ConfigAuditReportQuery,
    principal: Principal,
    now = new Date(),
  ): Promise<{ filename: string; pdf: Buffer; resources: number; failedChecks: number }> {
    this.assertEnabled();
    const found = (await this.repository.clusters(scope)).find(
      (entry) => entry.id === query.clusterId,
    );
    if (!found) throw new NotFoundException('Cluster not found');
    const filter = { clusterId: query.clusterId, namespace: query.namespace };
    const total = await this.repository.countFindings(scope, filter);
    if (total > this.env.EXPORT_MAX_ROWS) {
      throw new ExportTooLargeError(
        `The report would have ${String(total)} failed checks; the limit is ${String(this.env.EXPORT_MAX_ROWS)}.`,
      );
    }
    const [resourcePage, brand, logo] = await Promise.all([
      this.repository.listResources(scope, {
        ...filter,
        page: 1,
        pageSize: 10_000,
        sort: '-severity',
      }),
      this.branding.get(),
      this.branding.pdfLogo(),
    ]);
    const checksByResource = new Map<string, ConfigAuditFindingDto[]>();
    for await (const batch of this.repository.exportFindings(scope, filter)) {
      for (const row of batch) {
        const list = checksByResource.get(row.resourceId) ?? [];
        list.push(toConfigAuditFindingDto(row));
        checksByResource.set(row.resourceId, list);
      }
    }
    const resources: ConfigAuditReportResource[] = resourcePage.rows.map((row) => ({
      resource: toConfigAuditResourceDto(row),
      checks: (checksByResource.get(row.id) ?? []).sort(compareChecks),
    }));
    const pdf = await renderConfigAuditReportPdf({
      productName: brand.productName,
      tagline: brand.tagline,
      accentColor: brand.accentColor,
      logo,
      namespace: query.namespace,
      generatedAt: now,
      author: principal.label,
      resources,
    });
    const day = now.toISOString().slice(0, 10);
    // The namespace is the project; the cluster is not part of the name.
    return {
      filename: `vulnfleet-config-audit-${query.namespace}-${day}.pdf`,
      pdf,
      resources: resources.filter((entry) => entry.checks.length > 0).length,
      failedChecks: total,
    };
  }
}

const SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 } as const;

/** Most severe first, then by check id and id. */
export function compareChecks(a: ConfigAuditFindingDto, b: ConfigAuditFindingDto): number {
  return (
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    a.checkId.localeCompare(b.checkId) ||
    a.id.localeCompare(b.id)
  );
}
