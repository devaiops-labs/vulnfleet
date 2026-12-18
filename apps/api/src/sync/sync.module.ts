import { Module } from '@nestjs/common';
import { PolicyRepository } from '../settings/policy.repository.js';
import { ClusterClientFactory } from './cluster-client.factory.js';
import { ClusterLockService } from './cluster-lock.service.js';
import { ClusterSyncService } from './cluster-sync.service.js';
import { ConnectionTestService } from './connection-test.service.js';
import { SyncSchedulerService } from './sync-scheduler.service.js';
import { SbomSyncRepository } from './sbom-sync.repository.js';
import { ConfigAuditSyncRepository } from './config-audit-sync.repository.js';
import { SecretSyncRepository } from './secret-sync.repository.js';
import { SyncRepository } from './sync.repository.js';

@Module({
  providers: [
    SyncRepository,
    SbomSyncRepository,
    SecretSyncRepository,
    ConfigAuditSyncRepository,
    PolicyRepository,
    ClusterLockService,
    ClusterClientFactory,
    ClusterSyncService,
    ConnectionTestService,
    SyncSchedulerService,
  ],
  exports: [ClusterSyncService, SyncSchedulerService],
})
export class SyncModule {}
