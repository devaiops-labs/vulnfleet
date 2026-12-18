import { Inject, Injectable, Logger } from '@nestjs/common';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { DecryptionError } from '../crypto/token-cipher.js';
import type { ClusterClient, TrivyResource } from '../k8s/cluster-client.js';
import { ClusterApiError, toClusterApiError } from '../k8s/errors.js';
import { MetricsService } from '../metrics/metrics.service.js';
import { PolicyRepository } from '../settings/policy.repository.js';
import {
  excludedNamespacesOf,
  type VulnerabilityPolicy,
} from '../settings/vulnerability-policy.js';
import { ClusterClientFactory } from './cluster-client.factory.js';
import {
  parseConfigAuditReport,
  type ConfigAuditResource,
  type NormalizedConfigAuditReport,
} from './config-audit-report.js';
import {
  ConfigAuditSyncRepository,
  emptyConfigAuditCounters,
  type ConfigAuditCounters,
} from './config-audit-sync.repository.js';
import { parseExposedSecretReport, type NormalizedSecretReport } from './exposed-secret-report.js';
import { parseSbomReport, type NormalizedSbomReport } from './sbom-report.js';
import {
  emptySbomCounters,
  SbomSyncRepository,
  type SbomCounters,
} from './sbom-sync.repository.js';
import {
  emptySecretCounters,
  SecretSyncRepository,
  type SecretCounters,
} from './secret-sync.repository.js';
import { reportKeyOf, SyncRepository, type RunCounters } from './sync.repository.js';
import {
  parseTrivyReport,
  type CatalogEntry,
  type NormalizedReport,
  type ReportKey,
} from './trivy-report.js';

export class SyncAbortedError extends Error {
  constructor() {
    super('Sync interrupted by shutdown');
    this.name = 'SyncAbortedError';
  }
}

export interface SbomOutcome {
  status: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED';
  error: string | null;
  counters: SbomCounters;
}

export interface SecretOutcome {
  status: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED';
  error: string | null;
  counters: SecretCounters;
}

export interface ConfigAuditOutcome {
  status: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED';
  error: string | null;
  counters: ConfigAuditCounters;
}

export interface SyncOutcome {
  runId: string;
  status: 'SUCCESS' | 'PARTIAL' | 'FAILED';
  counters: RunCounters;
  errorMessage: string | null;
  /** Absent when SBOM is disabled or the vulnerability listing failed. */
  sbom?: SbomOutcome;
  /** Absent when exposed secrets are disabled or the vulnerability listing failed. */
  secrets?: SecretOutcome;
  /** Absent when config audit is disabled or the vulnerability listing failed. */
  configAudit?: ConfigAuditOutcome;
}

/** Turns any failure into a message that is safe to store and display. */
export function describeSyncError(error: unknown): string {
  if (error instanceof ClusterApiError) return error.message;
  if (error instanceof DecryptionError) return 'Stored token could not be decrypted';
  if (error instanceof SyncAbortedError) return error.message;
  return 'Internal error while storing reports (see collector logs)';
}

const RESOURCES: readonly { resource: TrivyResource; optional: boolean }[] = [
  { resource: 'vulnerabilityreports', optional: false },
  { resource: 'clustervulnerabilityreports', optional: true },
];

type SbomResource = 'sbomreports' | 'clustersbomreports';

const SBOM_RESOURCES: readonly { resource: SbomResource; optional: boolean }[] = [
  { resource: 'sbomreports', optional: false },
  { resource: 'clustersbomreports', optional: true },
];

const CONFIG_AUDIT_RESOURCES: readonly { resource: ConfigAuditResource; optional: boolean }[] = [
  { resource: 'configauditreports', optional: false },
  { resource: 'clusterconfigauditreports', optional: true },
];

/** The resources of a report stage cannot be listed: missing RBAC (403) or CRD (404). */
class StageUnavailableError extends Error {}

/** How a report stage (SBOM, exposed secrets, config audit) lists one resource. */
interface StageListing {
  resource: SbomResource | 'exposedsecretreports' | ConfigAuditResource;
  optional: boolean;
  pageSize: number;
  /** Reason stored when the resource does not exist (HTTP 404). */
  notFound: string;
  /** Stores one page; returns whether an invalid item could not be identified. */
  processPage: (items: readonly unknown[]) => Promise<{ unidentifiedSkips: boolean }>;
}

/**
 * Full sync of one cluster: paginated listing, idempotent upserts, and removal of
 * reports that disappeared, only after a complete and successful listing.
 */
@Injectable()
export class ClusterSyncService {
  private readonly logger = new Logger(ClusterSyncService.name);

  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(SyncRepository) private readonly repository: SyncRepository,
    @Inject(ClusterClientFactory) private readonly clients: ClusterClientFactory,
    @Inject(MetricsService) private readonly metrics: MetricsService,
    @Inject(PolicyRepository) private readonly policies: PolicyRepository,
    @Inject(SbomSyncRepository) private readonly sbom: SbomSyncRepository,
    @Inject(SecretSyncRepository) private readonly secrets: SecretSyncRepository,
    @Inject(ConfigAuditSyncRepository) private readonly configAudit: ConfigAuditSyncRepository,
  ) {}

  /**
   * Applies the current vulnerability policy to the cluster's stored data and refreshes
   * today's snapshot. Must be called while holding the cluster lock.
   */
  async applyPolicy(clusterId: string): Promise<VulnerabilityPolicy> {
    const policy = await this.policies.current();
    const changed = await this.repository.applyPolicy(clusterId, policy);
    // Namespace exclusions apply to SBOM reports too (docs/adr/0018, docs/adr/0021).
    await this.sbom.applyState(clusterId, excludedNamespacesOf(policy, clusterId));
    await this.secrets.applyState(clusterId, excludedNamespacesOf(policy, clusterId));
    await this.configAudit.applyState(clusterId, excludedNamespacesOf(policy, clusterId));
    await this.repository.refreshDailySnapshot(clusterId, new Date().toISOString().slice(0, 10));
    this.logger.log(
      { clusterId, fingerprint: policy.fingerprint, findingsChanged: changed },
      'Vulnerability settings applied',
    );
    return policy;
  }

  /** Must be called while holding the cluster lock. */
  async sync(
    clusterId: string,
    trigger: 'schedule' | 'manual',
    signal?: AbortSignal,
  ): Promise<SyncOutcome | undefined> {
    const credentials = await this.repository.findCredentials(clusterId);
    if (!credentials) return undefined;
    const startedAt = new Date();
    const runId = await this.repository.startRun(clusterId, trigger, startedAt);
    const counters: RunCounters = {
      pages: 0,
      reportsSeen: 0,
      reportsWritten: 0,
      reportsUnchanged: 0,
      reportsSkipped: 0,
      reportsDeleted: 0,
      findingsWritten: 0,
    };
    const log = { cluster: credentials.name, clusterId, runId };
    this.logger.log({ ...log, trigger }, 'Sync started');

    let client: ClusterClient | undefined;
    let status: SyncOutcome['status'];
    let errorMessage: string | null = null;
    let sbom: SbomOutcome | undefined;
    let secrets: SecretOutcome | undefined;
    let configAudit: ConfigAuditOutcome | undefined;
    try {
      const policy = await this.policies.current();
      client = this.clients.create(credentials);
      let unidentifiedSkips = false;
      for (const { resource, optional } of RESOURCES) {
        const result = await this.listResource(
          client,
          resource,
          optional,
          clusterId,
          runId,
          counters,
          policy,
          signal,
        );
        unidentifiedSkips ||= result.unidentifiedSkips;
      }
      if (unidentifiedSkips) {
        // An invalid item without a usable identity might be a stored report:
        // deleting anything would risk removing it.
        this.logger.warn(log, 'Removal skipped: some invalid reports could not be identified');
      } else {
        counters.reportsDeleted = await this.repository.sweep(clusterId, runId);
      }
      // Resolves superseded reports and re-reads the policy, in case it changed during the
      // listing; then refreshes today's snapshot.
      await this.applyPolicy(clusterId);
      status = counters.reportsSkipped > 0 ? 'PARTIAL' : 'SUCCESS';
      if (status === 'PARTIAL') {
        errorMessage = `${counters.reportsSkipped} report(s) skipped due to validation errors`;
      }
      // Separate stage: whatever happens here, the vulnerability data above stays as synced.
      if (this.env.SBOM_ENABLED) sbom = await this.syncSbom(client, clusterId, runId, log, signal);
      if (this.env.SECRETS_ENABLED) {
        secrets = await this.syncSecrets(client, clusterId, runId, log, signal);
      }
      if (this.env.CONFIG_AUDIT_ENABLED) {
        configAudit = await this.syncConfigAudit(client, clusterId, runId, log, signal);
      }
    } catch (error) {
      status = 'FAILED';
      errorMessage = describeSyncError(error);
      if (error instanceof ClusterApiError || error instanceof SyncAbortedError) {
        this.logger.warn({ ...log, reason: errorMessage }, 'Sync failed; nothing was deleted');
      } else {
        this.logger.error({ ...log, err: error }, 'Sync failed; nothing was deleted');
      }
    } finally {
      await client?.close();
    }
    if (status === 'FAILED' && counters.reportsWritten > 0) {
      // Reports written before the failure may be newer revisions: keep the selection of
      // current reports right. Nothing is deleted.
      await this.repository
        .applyPolicy(clusterId, await this.policies.current())
        .catch((error: unknown) => {
          this.logger.error({ ...log, err: error }, 'Applying vulnerability settings failed');
        });
    }

    const finishedAt = new Date();
    await this.repository.finishRun(clusterId, runId, {
      status,
      startedAt,
      finishedAt,
      counters,
      errorMessage,
    });
    if (sbom) {
      await this.sbom
        .finish(clusterId, runId, { ...sbom, at: finishedAt })
        .catch((error: unknown) => {
          this.logger.error({ ...log, err: error }, 'Storing the SBOM outcome failed');
        });
      this.metrics.recordSbomSync(credentials.name, sbom.status);
    }
    if (secrets) {
      await this.secrets
        .finish(clusterId, runId, { ...secrets, at: finishedAt })
        .catch((error: unknown) => {
          this.logger.error({ ...log, err: error }, 'Storing the exposed secret outcome failed');
        });
      this.metrics.recordSecretSync(credentials.name, secrets.status);
    }
    if (configAudit) {
      await this.configAudit
        .finish(clusterId, runId, { ...configAudit, at: finishedAt })
        .catch((error: unknown) => {
          this.logger.error({ ...log, err: error }, 'Storing the config audit outcome failed');
        });
      this.metrics.recordConfigAuditSync(credentials.name, configAudit.status);
    }
    this.metrics.recordSync({
      cluster: credentials.name,
      status,
      durationSeconds: (finishedAt.getTime() - startedAt.getTime()) / 1000,
      reportsSkipped: counters.reportsSkipped,
    });
    this.logger.log(
      {
        ...log,
        status,
        durationMs: finishedAt.getTime() - startedAt.getTime(),
        ...counters,
        ...(sbom ? { sbomStatus: sbom.status, sbomReports: sbom.counters.seen } : {}),
        ...(secrets ? { secretStatus: secrets.status, secretReports: secrets.counters.seen } : {}),
        ...(configAudit
          ? {
              configAuditStatus: configAudit.status,
              configAuditReports: configAudit.counters.seen,
            }
          : {}),
      },
      'Sync finished',
    );
    return {
      runId,
      status,
      counters,
      errorMessage,
      ...(sbom ? { sbom } : {}),
      ...(secrets ? { secrets } : {}),
      ...(configAudit ? { configAudit } : {}),
    };
  }

  /**
   * Config audit stage (docs/adr/0024): lists ConfigAuditReports and
   * ClusterConfigAuditReports after the exposed secrets and never throws, like the SBOM
   * stage. 403/404 on the namespaced resource make config audit unavailable for the cluster;
   * the cluster-scoped one is optional. Any other failure keeps the reports of the previous
   * sync (nothing is swept).
   */
  private async syncConfigAudit(
    client: ClusterClient,
    clusterId: string,
    runId: string,
    log: Record<string, string>,
    signal: AbortSignal | undefined,
  ): Promise<ConfigAuditOutcome> {
    const counters = emptyConfigAuditCounters();
    try {
      const policy = await this.policies.current();
      const excluded = excludedNamespacesOf(policy, clusterId);
      let unidentifiedSkips = false;
      for (const { resource, optional } of CONFIG_AUDIT_RESOURCES) {
        const result = await this.listStageResource(
          client,
          {
            resource,
            optional,
            pageSize: this.env.SYNC_PAGE_SIZE,
            notFound: `The ${resource} resource was not found (config audit scanning off or an old Trivy Operator)`,
            processPage: (items) =>
              this.processConfigAuditPage(items, resource, clusterId, runId, counters, excluded),
          },
          counters,
          signal,
        );
        unidentifiedSkips ||= result.unidentifiedSkips;
      }
      if (unidentifiedSkips) {
        this.logger.warn(
          log,
          'Config audit removal skipped: some invalid reports could not be identified',
        );
      } else {
        counters.deleted = await this.configAudit.sweep(clusterId, runId);
      }
      await this.configAudit.applyState(clusterId, excluded);
      const error =
        counters.skipped > 0
          ? `${String(counters.skipped)} config audit report(s) skipped due to validation errors`
          : null;
      return { status: 'AVAILABLE', error, counters };
    } catch (error) {
      if (error instanceof StageUnavailableError) {
        this.logger.warn({ ...log, reason: error.message }, 'Config audit reports unavailable');
        return { status: 'UNAVAILABLE', error: error.message, counters };
      }
      const message = describeSyncError(error);
      if (error instanceof ClusterApiError || error instanceof SyncAbortedError) {
        this.logger.warn(
          { ...log, reason: message },
          'Config audit sync failed; previous reports kept',
        );
      } else {
        this.logger.error(
          { ...log, err: error },
          'Config audit sync failed; previous reports kept',
        );
      }
      await this.policies
        .current()
        .then((policy) =>
          this.configAudit.applyState(clusterId, excludedNamespacesOf(policy, clusterId)),
        )
        .catch(() => undefined);
      return { status: 'FAILED', error: message, counters };
    }
  }

  private async processConfigAuditPage(
    items: readonly unknown[],
    resource: ConfigAuditResource,
    clusterId: string,
    runId: string,
    counters: ConfigAuditCounters,
    excluded: readonly string[],
  ): Promise<{ unidentifiedSkips: boolean }> {
    const now = new Date();
    const valid: NormalizedConfigAuditReport[] = [];
    const invalidKeys: ReportKey[] = [];
    let unidentifiedSkips = false;
    for (const item of items) {
      counters.seen += 1;
      const parsed = parseConfigAuditReport(item, resource);
      if (parsed.ok) {
        valid.push(parsed.report);
        const { droppedChecks, unknownSeverities } = parsed.report;
        if (droppedChecks > 0 || unknownSeverities > 0) {
          this.logger.warn(
            {
              clusterId,
              report: reportKeyOf(parsed.report.namespace, parsed.report.name),
              droppedChecks,
              unknownSeverities,
            },
            'Config audit checks over the limit dropped or stored with severity UNKNOWN',
          );
        }
        continue;
      }
      counters.skipped += 1;
      if (parsed.key) invalidKeys.push(parsed.key);
      else unidentifiedSkips = true;
      this.logger.warn(
        {
          clusterId,
          resource,
          report: parsed.key ? reportKeyOf(parsed.key.namespace, parsed.key.name) : '(unknown)',
          issues: parsed.issues,
        },
        'Invalid config audit report skipped',
      );
    }
    await this.configAudit.markSeenByKeys(clusterId, invalidKeys, runId, now);
    const existing = await this.configAudit.findHashes(clusterId, valid);
    const unchangedIds: string[] = [];
    for (const report of valid) {
      const current = existing.get(reportKeyOf(report.namespace, report.name));
      if (current?.contentHash === report.contentHash) {
        unchangedIds.push(current.id);
        continue;
      }
      await this.configAudit.writeReport(clusterId, runId, report, now, excluded);
      counters.written += 1;
    }
    await this.configAudit.markSeen(unchangedIds, runId, now);
    counters.unchanged += unchangedIds.length;
    return { unidentifiedSkips };
  }

  /**
   * SBOM stage (docs/adr/0021): lists SbomReports and ClusterSbomReports with a smaller page
   * and never throws. 403/404 make SBOM unavailable for the cluster; any other failure keeps
   * the SBOMs of the previous sync (nothing is swept).
   */
  private async syncSbom(
    client: ClusterClient,
    clusterId: string,
    runId: string,
    log: Record<string, string>,
    signal: AbortSignal | undefined,
  ): Promise<SbomOutcome> {
    const counters = emptySbomCounters();
    try {
      const policy = await this.policies.current();
      const excluded = excludedNamespacesOf(policy, clusterId);
      let unidentifiedSkips = false;
      for (const { resource, optional } of SBOM_RESOURCES) {
        const result = await this.listStageResource(
          client,
          {
            resource,
            optional,
            pageSize: this.env.SYNC_SBOM_PAGE_SIZE,
            notFound: `The ${resource} resource was not found (SBOM generation off or an old Trivy Operator)`,
            processPage: (items) =>
              this.processSbomPage(items, resource, clusterId, runId, counters, excluded),
          },
          counters,
          signal,
        );
        unidentifiedSkips ||= result.unidentifiedSkips;
      }
      if (unidentifiedSkips) {
        this.logger.warn(log, 'SBOM removal skipped: some invalid reports could not be identified');
      } else {
        counters.deleted = await this.sbom.sweep(clusterId, runId);
      }
      await this.sbom.applyState(clusterId, excluded);
      await this.sbom.deleteUnusedSboms();
      const error =
        counters.skipped > 0
          ? `${String(counters.skipped)} SBOM report(s) skipped due to validation errors`
          : null;
      return { status: 'AVAILABLE', error, counters };
    } catch (error) {
      if (error instanceof StageUnavailableError) {
        this.logger.warn({ ...log, reason: error.message }, 'SBOM reports unavailable');
        return { status: 'UNAVAILABLE', error: error.message, counters };
      }
      const message = describeSyncError(error);
      if (error instanceof ClusterApiError || error instanceof SyncAbortedError) {
        this.logger.warn({ ...log, reason: message }, 'SBOM sync failed; previous SBOMs kept');
      } else {
        this.logger.error({ ...log, err: error }, 'SBOM sync failed; previous SBOMs kept');
      }
      // Reports written before the failure may be newer revisions. Nothing is deleted.
      await this.policies
        .current()
        .then((policy) => this.sbom.applyState(clusterId, excludedNamespacesOf(policy, clusterId)))
        .catch(() => undefined);
      return { status: 'FAILED', error: message, counters };
    }
  }

  /**
   * Exposed secret stage (docs/adr/0023): lists ExposedSecretReports after the SBOMs and
   * never throws, like the SBOM stage. 403/404 make exposed secrets unavailable for the
   * cluster; any other failure keeps the reports of the previous sync (nothing is swept).
   * Secret values are masked by the parser before anything is stored or logged.
   */
  private async syncSecrets(
    client: ClusterClient,
    clusterId: string,
    runId: string,
    log: Record<string, string>,
    signal: AbortSignal | undefined,
  ): Promise<SecretOutcome> {
    const counters = emptySecretCounters();
    try {
      const policy = await this.policies.current();
      const excluded = excludedNamespacesOf(policy, clusterId);
      const { unidentifiedSkips } = await this.listStageResource(
        client,
        {
          resource: 'exposedsecretreports',
          optional: false,
          pageSize: this.env.SYNC_PAGE_SIZE,
          notFound:
            'The exposedsecretreports resource was not found (secret scanning off or an old Trivy Operator)',
          processPage: (items) =>
            this.processSecretPage(items, clusterId, runId, counters, excluded),
        },
        counters,
        signal,
      );
      if (unidentifiedSkips) {
        this.logger.warn(
          log,
          'Exposed secret removal skipped: some invalid reports could not be identified',
        );
      } else {
        counters.deleted = await this.secrets.sweep(clusterId, runId);
      }
      await this.secrets.applyState(clusterId, excluded);
      const error =
        counters.skipped > 0
          ? `${String(counters.skipped)} exposed secret report(s) skipped due to validation errors`
          : null;
      return { status: 'AVAILABLE', error, counters };
    } catch (error) {
      if (error instanceof StageUnavailableError) {
        this.logger.warn({ ...log, reason: error.message }, 'Exposed secret reports unavailable');
        return { status: 'UNAVAILABLE', error: error.message, counters };
      }
      const message = describeSyncError(error);
      if (error instanceof ClusterApiError || error instanceof SyncAbortedError) {
        this.logger.warn(
          { ...log, reason: message },
          'Exposed secret sync failed; previous reports kept',
        );
      } else {
        this.logger.error(
          { ...log, err: error },
          'Exposed secret sync failed; previous reports kept',
        );
      }
      await this.policies
        .current()
        .then((policy) =>
          this.secrets.applyState(clusterId, excludedNamespacesOf(policy, clusterId)),
        )
        .catch(() => undefined);
      return { status: 'FAILED', error: message, counters };
    }
  }

  /**
   * Lists one resource of a report stage page by page. 404 and 403 skip an optional resource
   * and make a required one unavailable (StageUnavailableError); an expired continue token
   * restarts the listing once; anything else is thrown.
   */
  private async listStageResource(
    client: ClusterClient,
    listing: StageListing,
    counters: { pages: number },
    signal: AbortSignal | undefined,
  ): Promise<{ unidentifiedSkips: boolean }> {
    const { resource, optional } = listing;
    let continueToken: string | undefined;
    let restarted = false;
    let unidentifiedSkips = false;
    for (;;) {
      if (signal?.aborted) throw new SyncAbortedError();
      let page;
      try {
        page = await client.listPage(resource, listing.pageSize, continueToken);
      } catch (error) {
        const clusterError = toClusterApiError(error);
        if ((clusterError.status === 404 || clusterError.status === 403) && optional) {
          return { unidentifiedSkips };
        }
        if (clusterError.status === 404) throw new StageUnavailableError(listing.notFound);
        if (clusterError.status === 403) {
          throw new StageUnavailableError(
            `Listing ${resource} is forbidden: apply the current vulnfleet-reader RBAC`,
          );
        }
        if (clusterError.status === 410 && !restarted) {
          restarted = true;
          continueToken = undefined;
          continue;
        }
        throw clusterError;
      }
      counters.pages += 1;
      const result = await listing.processPage(page.items);
      unidentifiedSkips ||= result.unidentifiedSkips;
      continueToken = page.continueToken;
      if (!continueToken) return { unidentifiedSkips };
    }
  }

  private async processSecretPage(
    items: readonly unknown[],
    clusterId: string,
    runId: string,
    counters: SecretCounters,
    excluded: readonly string[],
  ): Promise<{ unidentifiedSkips: boolean }> {
    const now = new Date();
    const valid: NormalizedSecretReport[] = [];
    const invalidKeys: ReportKey[] = [];
    let unidentifiedSkips = false;
    for (const item of items) {
      counters.seen += 1;
      const parsed = parseExposedSecretReport(item);
      if (parsed.ok) {
        valid.push(parsed.report);
        const { droppedSecrets, unknownSeverities } = parsed.report;
        if (droppedSecrets > 0 || unknownSeverities > 0) {
          this.logger.warn(
            {
              clusterId,
              report: reportKeyOf(parsed.report.namespace, parsed.report.name),
              droppedSecrets,
              unknownSeverities,
            },
            'Exposed secrets over the limit dropped or stored with severity UNKNOWN',
          );
        }
        continue;
      }
      counters.skipped += 1;
      if (parsed.key) invalidKeys.push(parsed.key);
      else unidentifiedSkips = true;
      // Issues carry paths and codes only, never a value of the report.
      this.logger.warn(
        {
          clusterId,
          resource: 'exposedsecretreports',
          report: parsed.key ? reportKeyOf(parsed.key.namespace, parsed.key.name) : '(unknown)',
          issues: parsed.issues,
        },
        'Invalid exposed secret report skipped',
      );
    }
    await this.secrets.markSeenByKeys(clusterId, invalidKeys, runId, now);
    const existing = await this.secrets.findHashes(clusterId, valid);
    const unchangedIds: string[] = [];
    for (const report of valid) {
      const current = existing.get(reportKeyOf(report.namespace, report.name));
      if (current?.contentHash === report.contentHash) {
        unchangedIds.push(current.id);
        continue;
      }
      await this.secrets.writeReport(clusterId, runId, report, now, excluded);
      counters.written += 1;
    }
    await this.secrets.markSeen(unchangedIds, runId, now);
    counters.unchanged += unchangedIds.length;
    return { unidentifiedSkips };
  }

  private async processSbomPage(
    items: readonly unknown[],
    resource: SbomResource,
    clusterId: string,
    runId: string,
    counters: SbomCounters,
    excluded: readonly string[],
  ): Promise<{ unidentifiedSkips: boolean }> {
    const now = new Date();
    const valid: NormalizedSbomReport[] = [];
    const invalidKeys: ReportKey[] = [];
    let unidentifiedSkips = false;
    for (const item of items) {
      counters.seen += 1;
      const parsed = parseSbomReport(item, resource);
      if (parsed.ok) {
        valid.push(parsed.report);
        if (parsed.report.droppedComponents > 0) {
          this.logger.warn(
            {
              clusterId,
              report: reportKeyOf(parsed.report.namespace, parsed.report.name),
              count: parsed.report.droppedComponents,
            },
            'SBOM components without a name or over the limit dropped',
          );
        }
        continue;
      }
      counters.skipped += 1;
      if (parsed.key) invalidKeys.push(parsed.key);
      else unidentifiedSkips = true;
      this.logger.warn(
        {
          clusterId,
          resource,
          report: parsed.key ? reportKeyOf(parsed.key.namespace, parsed.key.name) : '(unknown)',
          issues: parsed.issues,
        },
        'Invalid SBOM report skipped',
      );
    }
    await this.sbom.markSeenByKeys(clusterId, invalidKeys, runId, now);
    const existing = await this.sbom.findHashes(clusterId, valid);
    const unchangedIds: string[] = [];
    for (const report of valid) {
      const current = existing.get(reportKeyOf(report.namespace, report.name));
      if (current?.contentHash === report.contentHash) {
        unchangedIds.push(current.id);
        continue;
      }
      await this.sbom.writeReport(clusterId, runId, report, now, excluded);
      counters.written += 1;
    }
    await this.sbom.markSeen(unchangedIds, runId, now);
    counters.unchanged += unchangedIds.length;
    return { unidentifiedSkips };
  }

  private async listResource(
    client: ClusterClient,
    resource: TrivyResource,
    optional: boolean,
    clusterId: string,
    runId: string,
    counters: RunCounters,
    policy: VulnerabilityPolicy,
    signal: AbortSignal | undefined,
  ): Promise<{ unidentifiedSkips: boolean }> {
    let continueToken: string | undefined;
    let restarted = false;
    let unidentifiedSkips = false;
    for (;;) {
      if (signal?.aborted) throw new SyncAbortedError();
      let page;
      try {
        page = await client.listPage(resource, this.env.SYNC_PAGE_SIZE, continueToken);
      } catch (error) {
        const clusterError = toClusterApiError(error);
        if (clusterError.status === 404 && optional) {
          // Missing CRD for cluster-scoped reports is normal.
          return { unidentifiedSkips };
        }
        if (clusterError.status === 404) {
          throw new ClusterApiError(
            'http',
            `The ${resource} resource was not found (is the Trivy Operator installed?)`,
            404,
          );
        }
        if (clusterError.status === 410 && !restarted) {
          // The continue token expired: start the listing again, once. Reports
          // already marked as seen stay marked.
          restarted = true;
          continueToken = undefined;
          continue;
        }
        throw clusterError;
      }
      counters.pages += 1;
      const result = await this.processPage(
        page.items,
        resource,
        clusterId,
        runId,
        counters,
        policy,
      );
      unidentifiedSkips ||= result.unidentifiedSkips;
      continueToken = page.continueToken;
      if (!continueToken) return { unidentifiedSkips };
    }
  }

  private async processPage(
    items: readonly unknown[],
    resource: TrivyResource,
    clusterId: string,
    runId: string,
    counters: RunCounters,
    policy: VulnerabilityPolicy,
  ): Promise<{ unidentifiedSkips: boolean }> {
    const now = new Date();
    const valid: NormalizedReport[] = [];
    const invalidKeys: ReportKey[] = [];
    let unidentifiedSkips = false;

    for (const item of items) {
      counters.reportsSeen += 1;
      const parsed = parseTrivyReport(item, resource);
      if (parsed.ok) {
        valid.push(parsed.report);
        if (parsed.report.duplicateFindings > 0) {
          this.logger.debug(
            {
              clusterId,
              report: reportKeyOf(parsed.report.namespace, parsed.report.name),
              count: parsed.report.duplicateFindings,
            },
            'Repeated vulnerability entries dropped',
          );
        }
        if (parsed.report.unknownSeverities > 0) {
          this.logger.warn(
            {
              clusterId,
              report: reportKeyOf(parsed.report.namespace, parsed.report.name),
              count: parsed.report.unknownSeverities,
            },
            'Unrecognized severities stored as UNKNOWN',
          );
        }
        continue;
      }
      counters.reportsSkipped += 1;
      if (parsed.key) invalidKeys.push(parsed.key);
      else unidentifiedSkips = true;
      this.logger.warn(
        {
          clusterId,
          resource,
          report: parsed.key ? reportKeyOf(parsed.key.namespace, parsed.key.name) : '(unknown)',
          issues: parsed.issues,
        },
        'Invalid report skipped',
      );
    }

    await this.repository.markSeenByKeys(clusterId, invalidKeys, runId, now);

    const existing = await this.repository.findHashes(clusterId, valid);
    const unchangedIds: string[] = [];
    const changed: NormalizedReport[] = [];
    for (const report of valid) {
      const current = existing.get(reportKeyOf(report.namespace, report.name));
      if (current?.contentHash === report.contentHash) unchangedIds.push(current.id);
      else changed.push(report);
    }
    await this.repository.markSeen(unchangedIds, runId, now);
    counters.reportsUnchanged += unchangedIds.length;

    const catalog = new Map<string, CatalogEntry>();
    for (const report of changed) {
      for (const entry of report.catalog) if (!catalog.has(entry.id)) catalog.set(entry.id, entry);
    }
    await this.repository.upsertCatalog([...catalog.values()]);
    for (const report of changed) {
      counters.findingsWritten += await this.repository.writeReport(
        clusterId,
        runId,
        report,
        now,
        policy,
      );
      counters.reportsWritten += 1;
    }
    return { unidentifiedSkips };
  }
}
