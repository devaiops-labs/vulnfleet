import { Inject, Injectable, Logger } from '@nestjs/common';
import type { ConnectionTestCheck } from '@vulnfleet/shared';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import type { ClusterClient, TrivyResource } from '../k8s/cluster-client.js';
import { toClusterApiError } from '../k8s/errors.js';
import { ClusterClientFactory } from './cluster-client.factory.js';
import { describeSyncError } from './cluster-sync.service.js';
import { SyncRepository } from './sync.repository.js';

/**
 * Executes "test connection" requests recorded by the api (docs/adr/0005).
 * Uses the same client as the sync, with limit=1 so it reads almost nothing.
 */
@Injectable()
export class ConnectionTestService {
  private readonly logger = new Logger(ConnectionTestService.name);

  constructor(
    @Inject(SyncRepository) private readonly repository: SyncRepository,
    @Inject(ClusterClientFactory) private readonly clients: ClusterClientFactory,
    @Inject(ENV) private readonly env: Env,
  ) {}

  async run(testId: string, clusterId: string): Promise<void> {
    const startedAt = new Date();
    const checks: ConnectionTestCheck[] = [];
    let client: ClusterClient | undefined;
    try {
      const credentials = await this.repository.findCredentials(clusterId);
      if (!credentials) return;
      try {
        client = this.clients.create(credentials);
        checks.push({ name: 'configuration', ok: true, message: 'URL, CA, and token are usable' });
      } catch (error) {
        checks.push({ name: 'configuration', ok: false, message: describeSyncError(error) });
      }
      if (client) {
        checks.push(await this.check(client, 'vulnerabilityreports', false));
        checks.push(await this.check(client, 'clustervulnerabilityreports', true));
        if (this.env.SBOM_ENABLED) {
          // Optional: without them only the SBOM area is unavailable (docs/adr/0021).
          checks.push(await this.check(client, 'sbomreports', true));
          checks.push(await this.check(client, 'clustersbomreports', true));
        }
        if (this.env.SECRETS_ENABLED) {
          // Optional: without it only the Exposed Secrets area is unavailable (docs/adr/0023).
          checks.push(await this.check(client, 'exposedsecretreports', true));
        }
        if (this.env.CONFIG_AUDIT_ENABLED) {
          // Optional: without them only the Config Audit area is unavailable (docs/adr/0024).
          checks.push(await this.check(client, 'configauditreports', true));
          checks.push(await this.check(client, 'clusterconfigauditreports', true));
        }
      }
    } finally {
      await client?.close();
    }
    const succeeded = checks.length > 0 && checks.every((check) => check.ok);
    const failed = checks.find((check) => !check.ok);
    await this.repository.completeConnectionTest(testId, {
      succeeded,
      message: succeeded ? 'Connection succeeded' : (failed?.message ?? 'Connection failed'),
      checks,
      startedAt,
      finishedAt: new Date(),
    });
    this.logger.log({ testId, clusterId, succeeded }, 'Connection test finished');
  }

  private async check(
    client: ClusterClient,
    resource: TrivyResource,
    optional: boolean,
  ): Promise<ConnectionTestCheck> {
    try {
      await client.listPage(resource, 1);
      return { name: `list ${resource}`, ok: true, message: 'Allowed' };
    } catch (error) {
      const clusterError = toClusterApiError(error);
      if (optional && clusterError.status === 404) {
        return {
          name: `list ${resource}`,
          ok: true,
          message: 'Resource not installed in this cluster (optional)',
        };
      }
      if (optional && clusterError.status === 403 && resource.includes('sbom')) {
        return {
          name: `list ${resource}`,
          ok: true,
          message: 'Forbidden: SBOM reports will be unavailable (apply the current RBAC)',
        };
      }
      if (optional && clusterError.status === 403 && resource === 'exposedsecretreports') {
        return {
          name: `list ${resource}`,
          ok: true,
          message: 'Forbidden: exposed secrets will be unavailable (apply the current RBAC)',
        };
      }
      if (optional && clusterError.status === 403 && resource.includes('configaudit')) {
        return {
          name: `list ${resource}`,
          ok: true,
          message: 'Forbidden: config audit reports will be unavailable (apply the current RBAC)',
        };
      }
      return { name: `list ${resource}`, ok: false, message: clusterError.message };
    }
  }
}
