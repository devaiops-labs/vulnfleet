import { Inject, Injectable } from '@nestjs/common';
import { collectDefaultMetrics, Counter, Gauge, Histogram, Registry } from '@prometheus-io/client';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { ClusterMetricsRepository, type ClusterMetricsRow } from './cluster-metrics.repository.js';

export type MetricsComponent = 'api' | 'collector';
export const METRICS_COMPONENT = Symbol('METRICS_COMPONENT');

export type SyncMetricStatus = 'SUCCESS' | 'PARTIAL' | 'FAILED';

export interface SyncMetricSample {
  cluster: string;
  status: SyncMetricStatus;
  durationSeconds: number;
  reportsSkipped: number;
}

/** Labels never contain user input other than route templates and cluster names. */
@Injectable()
export class MetricsService {
  readonly registry = new Registry();
  private readonly httpRequests: Counter<'method' | 'route' | 'status'>;
  private readonly httpDuration: Histogram<'method' | 'route' | 'status'>;
  private readonly syncRuns: Counter<'cluster' | 'status'>;
  private readonly syncDuration: Histogram<'cluster' | 'status'>;
  private readonly invalidReports: Counter<'cluster'>;
  private readonly sbomSyncs: Counter<'cluster' | 'status'>;
  private readonly secretSyncs: Counter<'cluster' | 'status'>;
  private readonly configAuditSyncs: Counter<'cluster' | 'status'>;
  /** Cluster rows of the scrape in progress, shared by the per-cluster gauges. */
  private clusterRows: Promise<ClusterMetricsRow[]> | undefined;

  constructor(
    @Inject(ENV) env: Env,
    @Inject(METRICS_COMPONENT) component: MetricsComponent,
    @Inject(ClusterMetricsRepository) private readonly clusters: ClusterMetricsRepository,
  ) {
    this.registry.setDefaultLabels({ component });
    collectDefaultMetrics({ register: this.registry, prefix: 'vulnfleet_' });
    new Gauge({
      name: 'vulnfleet_build_info',
      help: 'Version of the running process (always 1).',
      labelNames: ['version'],
      registers: [this.registry],
    }).set({ version: env.APP_VERSION }, 1);

    this.httpRequests = new Counter({
      name: 'vulnfleet_http_requests_total',
      help: 'HTTP requests handled, by route template and status code.',
      labelNames: ['method', 'route', 'status'],
      registers: [this.registry],
    });
    this.httpDuration = new Histogram({
      name: 'vulnfleet_http_request_duration_seconds',
      help: 'HTTP request duration, by route template and status code.',
      labelNames: ['method', 'route', 'status'],
      buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30],
      registers: [this.registry],
    });
    this.syncRuns = new Counter({
      name: 'vulnfleet_sync_runs_total',
      help: 'Finished cluster syncs, by status (success, partial, failed).',
      labelNames: ['cluster', 'status'],
      registers: [this.registry],
    });
    this.syncDuration = new Histogram({
      name: 'vulnfleet_sync_duration_seconds',
      help: 'Duration of finished cluster syncs.',
      labelNames: ['cluster', 'status'],
      buckets: [1, 2.5, 5, 10, 30, 60, 120, 300, 600, 1800],
      registers: [this.registry],
    });
    this.invalidReports = new Counter({
      name: 'vulnfleet_sync_invalid_reports_total',
      help: 'Reports skipped because they failed validation.',
      labelNames: ['cluster'],
      registers: [this.registry],
    });

    this.sbomSyncs = new Counter({
      name: 'vulnfleet_sbom_syncs_total',
      help: 'SBOM stages of cluster syncs, by status (available, unavailable, failed).',
      labelNames: ['cluster', 'status'],
      registers: [this.registry],
    });

    this.secretSyncs = new Counter({
      name: 'vulnfleet_secret_syncs_total',
      help: 'Exposed secret stages of cluster syncs, by status (available, unavailable, failed).',
      labelNames: ['cluster', 'status'],
      registers: [this.registry],
    });

    this.configAuditSyncs = new Counter({
      name: 'vulnfleet_config_audit_syncs_total',
      help: 'Config audit stages of cluster syncs, by status (available, unavailable, failed).',
      labelNames: ['cluster', 'status'],
      registers: [this.registry],
    });

    if (component === 'collector') this.registerClusterGauges();
  }

  recordHttp(method: string, route: string, status: number, seconds: number): void {
    const labels = { method, route, status: String(status) };
    this.httpRequests.inc(labels);
    this.httpDuration.observe(labels, seconds);
  }

  recordSync(sample: SyncMetricSample): void {
    const status = sample.status.toLowerCase();
    this.syncRuns.inc({ cluster: sample.cluster, status });
    this.syncDuration.observe({ cluster: sample.cluster, status }, sample.durationSeconds);
    if (sample.reportsSkipped > 0) {
      this.invalidReports.inc({ cluster: sample.cluster }, sample.reportsSkipped);
    }
  }

  recordSbomSync(cluster: string, status: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED'): void {
    this.sbomSyncs.inc({ cluster, status: status.toLowerCase() });
  }

  recordSecretSync(cluster: string, status: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED'): void {
    this.secretSyncs.inc({ cluster, status: status.toLowerCase() });
  }

  recordConfigAuditSync(cluster: string, status: 'AVAILABLE' | 'UNAVAILABLE' | 'FAILED'): void {
    this.configAuditSyncs.inc({ cluster, status: status.toLowerCase() });
  }

  async render(): Promise<string> {
    this.clusterRows = undefined;
    try {
      return await this.registry.metrics();
    } finally {
      this.clusterRows = undefined;
    }
  }

  get contentType(): string {
    return this.registry.contentType;
  }

  /**
   * Per-cluster state read from the database at scrape time, so it survives restarts
   * and is the same whichever collector replica is scraped.
   */
  private registerClusterGauges(): void {
    // Every gauge reads the same snapshot: one query per scrape, not one per gauge.
    const rows = (): Promise<ClusterMetricsRow[]> => (this.clusterRows ??= this.clusters.list());
    const registry = this.registry;
    const define = (
      name: string,
      help: string,
      value: (row: ClusterMetricsRow) => number | undefined,
    ): void => {
      new Gauge({
        name,
        help,
        labelNames: ['cluster'],
        registers: [registry],
        async collect() {
          this.reset();
          for (const row of await rows()) {
            const sample = value(row);
            if (sample !== undefined) this.set({ cluster: row.name }, sample);
          }
        },
      });
    };
    new Gauge({
      name: 'vulnfleet_clusters',
      help: 'Registered clusters.',
      registers: [registry],
      async collect() {
        this.set((await rows()).length);
      },
    });
    define('vulnfleet_cluster_enabled', '1 when the cluster is enabled for sync.', (row) =>
      row.enabled ? 1 : 0,
    );
    define(
      'vulnfleet_cluster_last_success_timestamp_seconds',
      'Unix time of the last successful (or partial) sync of each cluster.',
      (row) => (row.lastSuccessfulSyncAt ? row.lastSuccessfulSyncAt.getTime() / 1000 : undefined),
    );
    define(
      'vulnfleet_cluster_up',
      '1 when the last sync of the cluster succeeded or was partial, 0 when it failed.',
      (row) => (row.lastSyncStatus ? (row.lastSyncStatus === 'FAILED' ? 0 : 1) : undefined),
    );
    define(
      'vulnfleet_cluster_reports',
      'Reports stored for each cluster.',
      (row) => row.reportCount,
    );
    define(
      'vulnfleet_cluster_findings',
      'Vulnerability occurrences stored for each cluster.',
      (row) => row.findingCount,
    );
  }
}
