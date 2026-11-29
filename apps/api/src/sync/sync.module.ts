import { Module } from '@nestjs/common';
import { ClusterClientFactory } from './cluster-client.factory.js';
import { ClusterLockService } from './cluster-lock.service.js';
import { ClusterSyncService } from './cluster-sync.service.js';
import { ConnectionTestService } from './connection-test.service.js';
import { SyncSchedulerService } from './sync-scheduler.service.js';
import { SyncRepository } from './sync.repository.js';

@Module({
  providers: [
    SyncRepository,
    ClusterLockService,
    ClusterClientFactory,
    ClusterSyncService,
    ConnectionTestService,
    SyncSchedulerService,
  ],
  exports: [ClusterSyncService, SyncSchedulerService],
})
export class SyncModule {}
