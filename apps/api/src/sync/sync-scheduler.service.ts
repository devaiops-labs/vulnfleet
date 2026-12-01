import {
  Inject,
  Injectable,
  Logger,
  type OnApplicationBootstrap,
  type OnApplicationShutdown,
} from '@nestjs/common';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { PolicyRepository } from '../settings/policy.repository.js';
import { ClusterLockService } from './cluster-lock.service.js';
import { ClusterSyncService } from './cluster-sync.service.js';
import { ConnectionTestService } from './connection-test.service.js';
import { SyncRepository } from './sync.repository.js';

const DAY_MS = 86_400_000;
const RETENTION_INTERVAL_MS = 3_600_000;
const CONNECTION_TEST_CONCURRENCY = 2;
const SHUTDOWN_GRACE_MS = 20_000;

/**
 * Collector loop. Every tick it starts syncs for due clusters (up to
 * SYNC_CONCURRENCY at once, each under a per-cluster advisory lock), applies changed
 * vulnerability settings, runs pending connection tests, and hourly purges history
 * past its retention.
 * A failure in one cluster never affects the others.
 */
@Injectable()
export class SyncSchedulerService implements OnApplicationBootstrap, OnApplicationShutdown {
  private readonly logger = new Logger(SyncSchedulerService.name);
  private timer: NodeJS.Timeout | undefined;
  private readonly inFlight = new Map<string, Promise<void>>();
  private readonly testsInFlight = new Set<Promise<void>>();
  private readonly abort = new AbortController();
  private ticking = false;
  private lastRetentionAt = 0;

  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(SyncRepository) private readonly repository: SyncRepository,
    @Inject(ClusterLockService) private readonly locks: ClusterLockService,
    @Inject(ClusterSyncService) private readonly syncs: ClusterSyncService,
    @Inject(ConnectionTestService) private readonly tests: ConnectionTestService,
    @Inject(PolicyRepository) private readonly policies: PolicyRepository,
  ) {}

  onApplicationBootstrap(): void {
    this.logger.log(
      { tickSeconds: this.env.COLLECTOR_TICK_SECONDS, concurrency: this.env.SYNC_CONCURRENCY },
      'Collector scheduler started',
    );
    this.timer = setInterval(() => {
      void this.tick();
    }, this.env.COLLECTOR_TICK_SECONDS * 1_000);
    void this.tick();
  }

  async onApplicationShutdown(signal?: string): Promise<void> {
    clearInterval(this.timer);
    this.abort.abort();
    const pending = [...this.inFlight.values(), ...this.testsInFlight];
    this.logger.log({ signal, pending: pending.length }, 'Collector scheduler stopping');
    await Promise.race([
      Promise.allSettled(pending),
      new Promise((resolve) => setTimeout(resolve, SHUTDOWN_GRACE_MS).unref()),
    ]);
  }

  /** One scheduling pass. Public for tests. */
  async tick(): Promise<void> {
    if (this.ticking || this.abort.signal.aborted) return;
    this.ticking = true;
    try {
      await this.scheduleSyncs();
      await this.schedulePolicyUpdates();
      await this.scheduleConnectionTests();
      await this.runRetentionIfDue();
    } catch (error) {
      this.logger.error({ err: error }, 'Scheduler tick failed');
    } finally {
      this.ticking = false;
    }
  }

  /** Waits for all running work. Used by tests. */
  async idle(): Promise<void> {
    await Promise.allSettled([...this.inFlight.values(), ...this.testsInFlight]);
  }

  private async scheduleSyncs(): Promise<void> {
    const free = this.env.SYNC_CONCURRENCY - this.inFlight.size;
    if (free <= 0) return;
    const due = await this.repository.findDueClusters(new Date(), [...this.inFlight.keys()], free);
    for (const cluster of due) {
      const task = this.locks
        .withClusterLock(cluster.id, () =>
          this.syncs.sync(cluster.id, cluster.manual ? 'manual' : 'schedule', this.abort.signal),
        )
        .then((outcome) => {
          if (!outcome.acquired) {
            this.logger.debug({ cluster: cluster.name }, 'Cluster is locked by another collector');
          }
        })
        .catch((error: unknown) => {
          this.logger.error({ err: error, cluster: cluster.name }, 'Cluster sync crashed');
        })
        .finally(() => {
          this.inFlight.delete(cluster.id);
        });
      this.inFlight.set(cluster.id, task);
    }
  }

  /**
   * Applies changed vulnerability settings (or an expired suppression) to clusters whose
   * data reflects an older policy, without contacting them. Shares the sync slots and
   * the cluster lock with syncs; a cluster being synced is applied at the end of its sync.
   */
  private async schedulePolicyUpdates(): Promise<void> {
    const free = this.env.SYNC_CONCURRENCY - this.inFlight.size;
    if (free <= 0) return;
    const policy = await this.policies.current();
    const pending = (await this.policies.pendingClusters(policy.fingerprint))
      .filter((cluster) => !this.inFlight.has(cluster.id))
      .slice(0, free);
    for (const cluster of pending) {
      const task = this.locks
        .withClusterLock(cluster.id, () => this.syncs.applyPolicy(cluster.id))
        .then(() => undefined)
        .catch((error: unknown) => {
          this.logger.error(
            { err: error, cluster: cluster.name },
            'Applying vulnerability settings failed',
          );
        })
        .finally(() => {
          this.inFlight.delete(cluster.id);
        });
      this.inFlight.set(cluster.id, task);
    }
  }

  private async scheduleConnectionTests(): Promise<void> {
    const free = CONNECTION_TEST_CONCURRENCY - this.testsInFlight.size;
    if (free <= 0) return;
    await this.repository.requeueStaleConnectionTests(new Date(Date.now() - 5 * 60_000));
    const claimed = await this.repository.claimConnectionTests(free, new Date());
    for (const test of claimed) {
      const task: Promise<void> = this.tests
        .run(test.id, test.clusterId)
        .catch((error: unknown) => {
          this.logger.error({ err: error, testId: test.id }, 'Connection test crashed');
        })
        .finally(() => {
          this.testsInFlight.delete(task);
        });
      this.testsInFlight.add(task);
    }
  }

  private async runRetentionIfDue(): Promise<void> {
    if (Date.now() - this.lastRetentionAt < RETENTION_INTERVAL_MS) return;
    this.lastRetentionAt = Date.now();
    await this.runRetention();
  }

  /** Deletes history past its retention window. Public for tests. */
  async runRetention(): Promise<void> {
    const now = Date.now();
    const deleted = await this.repository.purgeHistory({
      dailyStats: new Date(now - this.env.RETENTION_DAILY_STATS_DAYS * DAY_MS),
      dailyCves: new Date(now - this.env.RETENTION_DAILY_CVES_DAYS * DAY_MS),
      syncRuns: new Date(now - this.env.RETENTION_SYNC_RUNS_DAYS * DAY_MS),
      connectionTests: new Date(now - 7 * DAY_MS),
      audit: new Date(now - this.env.RETENTION_AUDIT_DAYS * DAY_MS),
      sessionsIdle: new Date(now - this.env.SESSION_IDLE_MINUTES * 60_000),
      now: new Date(now),
    });
    const fleetDays = await this.repository.rebuildFleetStats();
    this.logger.log({ deleted, fleetDays }, 'Retention purge finished');
  }
}
