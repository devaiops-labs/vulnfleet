import {
  clusterSchema,
  connectionTestCheckSchema,
  connectionTestSchema,
  syncRunSchema,
  type ClusterDto,
  type ConnectionTestDto,
  type SyncRunDto,
} from '@vulnfleet/shared';
import { z } from 'zod';
import type { ConnectionTest, SyncRun } from '../generated/prisma/client.js';
import { inspectCaBundle } from './ca-certificate.js';
import type { ClusterRecord } from './clusters.repository.js';

const iso = (value: Date) => value.toISOString();
const isoOrNull = (value: Date | null) => (value ? value.toISOString() : null);

export function isStale(cluster: ClusterRecord, now: Date): boolean {
  if (!cluster.lastSuccessfulSyncAt) return true;
  return (
    now.getTime() - cluster.lastSuccessfulSyncAt.getTime() > cluster.syncIntervalSeconds * 3_000
  );
}

/** Output is validated with the shared schema: the token can never leak through it. */
export function toClusterDto(cluster: ClusterRecord, now = new Date()): ClusterDto {
  const ca = inspectCaBundle(cluster.caCertPem);
  return clusterSchema.parse({
    id: cluster.id,
    name: cluster.name,
    displayName: cluster.displayName,
    apiUrl: cluster.apiUrl,
    caCertPem: cluster.caCertPem,
    caCertFingerprintSha256: ca?.fingerprintSha256 ?? '',
    caCertNotAfter: iso(ca?.notAfter ?? new Date(0)),
    tokenUpdatedAt: iso(cluster.tokenUpdatedAt),
    syncIntervalSeconds: cluster.syncIntervalSeconds,
    enabled: cluster.enabled,
    syncRequestedAt: isoOrNull(cluster.syncRequestedAt),
    lastSyncStartedAt: isoOrNull(cluster.lastSyncStartedAt),
    lastSyncFinishedAt: isoOrNull(cluster.lastSyncFinishedAt),
    lastSuccessfulSyncAt: isoOrNull(cluster.lastSuccessfulSyncAt),
    lastSyncStatus: cluster.lastSyncStatus,
    lastSyncError: cluster.lastSyncError,
    lastSyncDurationMs: cluster.lastSyncDurationMs,
    reportCount: cluster.reportCount,
    findingCount: cluster.findingCount,
    sbomStatus: cluster.sbomStatus,
    sbomError: cluster.sbomError,
    sbomSyncedAt: isoOrNull(cluster.sbomSyncedAt),
    sbomReportCount: cluster.sbomReportCount,
    secretStatus: cluster.secretStatus,
    secretError: cluster.secretError,
    secretSyncedAt: isoOrNull(cluster.secretSyncedAt),
    secretReportCount: cluster.secretReportCount,
    configAuditStatus: cluster.configAuditStatus,
    configAuditError: cluster.configAuditError,
    configAuditSyncedAt: isoOrNull(cluster.configAuditSyncedAt),
    configAuditReportCount: cluster.configAuditReportCount,
    stale: isStale(cluster, now),
    createdAt: iso(cluster.createdAt),
    updatedAt: iso(cluster.updatedAt),
  });
}

export function toSyncRunDto(run: SyncRun): SyncRunDto {
  return syncRunSchema.parse({
    ...run,
    startedAt: iso(run.startedAt),
    finishedAt: isoOrNull(run.finishedAt),
  });
}

const storedChecksSchema = z.object({ checks: z.array(connectionTestCheckSchema) });

export function toConnectionTestDto(test: ConnectionTest): ConnectionTestDto {
  const details = storedChecksSchema.safeParse(test.details);
  return connectionTestSchema.parse({
    id: test.id,
    clusterId: test.clusterId,
    status: test.status,
    requestedAt: iso(test.requestedAt),
    startedAt: isoOrNull(test.startedAt),
    finishedAt: isoOrNull(test.finishedAt),
    durationMs: test.durationMs,
    message: test.message,
    checks: details.success ? details.data.checks : [],
  });
}
