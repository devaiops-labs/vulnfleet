import { Module } from '@nestjs/common';
import { LoggerModule } from './common/logger.module.js';
import { ConfigModule } from './config/config.module.js';
import { CryptoModule } from './crypto/crypto.module.js';
import { HealthModule } from './health/health.module.js';
import { MetricsModule } from './metrics/metrics.module.js';
import { PrismaModule } from './prisma/prisma.module.js';
import { SyncModule } from './sync/sync.module.js';

/** Collector process: sync loop plus a small HTTP server for health probes. */
@Module({
  imports: [
    ConfigModule,
    LoggerModule,
    PrismaModule,
    CryptoModule,
    HealthModule,
    MetricsModule.forRoot('collector'),
    SyncModule,
  ],
})
export class CollectorModule {}
