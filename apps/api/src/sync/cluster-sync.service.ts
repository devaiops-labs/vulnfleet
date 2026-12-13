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
import { parseSbomReport, type NormalizedSbomReport } from './sbom-report.js';
import {
  emptySbomCounters,
  SbomSyncRepository,
  type SbomCounters,
} from './sbom-sync.repository.js';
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

export interface SyncOutcome {
  runId: string;
  status: 'SUCCESS' | 'PARTIAL' | 'FAILED';
  counters: RunCounters;
  errorMessage: string | null;
  /** Absent when SBOM is disabled or the vulnerability listing failed. */
  sbom?: SbomOutcome;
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

/** The SBOM resources cannot be listed: missing RBAC (403) or CRD (404). */
class SbomUnavailableError extends Error {}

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
      },
      'Sync finished',
    );
    return { runId, status, counters, errorMessage, ...(sbom ? { sbom } : {}) };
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
        const result = await this.listSbomResource(
          client,
          resource,
          optional,
          clusterId,
          runId,
          counters,
          excluded,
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
      if (error instanceof SbomUnavailableError) {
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

  private async listSbomResource(
    client: ClusterClient,
    resource: SbomResource,
    optional: boolean,
    clusterId: string,
    runId: string,
    counters: SbomCounters,
    excluded: readonly string[],
    signal: AbortSignal | undefined,
  ): Promise<{ unidentifiedSkips: boolean }> {
    let continueToken: string | undefined;
    let restarted = false;
    let unidentifiedSkips = false;
    for (;;) {
      if (signal?.aborted) throw new SyncAbortedError();
      let page;
      try {
        page = await client.listPage(resource, this.env.SYNC_SBOM_PAGE_SIZE, continueToken);
      } catch (error) {
        const clusterError = toClusterApiError(error);
        if ((clusterError.status === 404 || clusterError.status === 403) && optional) {
          return { unidentifiedSkips };
        }
        if (clusterError.status === 404) {
          throw new SbomUnavailableError(
            `The ${resource} resource was not found (SBOM generation off or an old Trivy Operator)`,
          );
        }
        if (clusterError.status === 403) {
          throw new SbomUnavailableError(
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
      const result = await this.processSbomPage(
        page.items,
        resource,
        clusterId,
        runId,
        counters,
        excluded,
      );
      unidentifiedSkips ||= result.unidentifiedSkips;
      continueToken = page.continueToken;
      if (!continueToken) return { unidentifiedSkips };
    }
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
