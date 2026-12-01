import { Inject, Injectable, Logger } from '@nestjs/common';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { DecryptionError } from '../crypto/token-cipher.js';
import type { ClusterClient, TrivyResource } from '../k8s/cluster-client.js';
import { ClusterApiError, toClusterApiError } from '../k8s/errors.js';
import { MetricsService } from '../metrics/metrics.service.js';
import { PolicyRepository } from '../settings/policy.repository.js';
import type { VulnerabilityPolicy } from '../settings/vulnerability-policy.js';
import { ClusterClientFactory } from './cluster-client.factory.js';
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

export interface SyncOutcome {
  runId: string;
  status: 'SUCCESS' | 'PARTIAL' | 'FAILED';
  counters: RunCounters;
  errorMessage: string | null;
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
  ) {}

  /**
   * Applies the current vulnerability policy to the cluster's stored data and refreshes
   * today's snapshot. Must be called while holding the cluster lock.
   */
  async applyPolicy(clusterId: string): Promise<VulnerabilityPolicy> {
    const policy = await this.policies.current();
    const changed = await this.repository.applyPolicy(clusterId, policy);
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
    this.metrics.recordSync({
      cluster: credentials.name,
      status,
      durationSeconds: (finishedAt.getTime() - startedAt.getTime()) / 1000,
      reportsSkipped: counters.reportsSkipped,
    });
    this.logger.log(
      { ...log, status, durationMs: finishedAt.getTime() - startedAt.getTime(), ...counters },
      'Sync finished',
    );
    return { runId, status, counters, errorMessage };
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
