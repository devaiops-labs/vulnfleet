import type { LoggerService } from '@nestjs/common';
import { Test, type TestingModule } from '@nestjs/testing';
import { ConfigModule, ENV } from '../../src/config/config.module.js';
import { CryptoModule } from '../../src/crypto/crypto.module.js';
import { MetricsModule } from '../../src/metrics/metrics.module.js';
import { MetricsService } from '../../src/metrics/metrics.service.js';
import { PrismaModule } from '../../src/prisma/prisma.module.js';
import { PrismaService } from '../../src/prisma/prisma.service.js';
import { ClusterLockService } from '../../src/sync/cluster-lock.service.js';
import { ClusterSyncService } from '../../src/sync/cluster-sync.service.js';
import { SyncSchedulerService } from '../../src/sync/sync-scheduler.service.js';
import { SyncModule } from '../../src/sync/sync.module.js';
import { clusterTokenAad, TokenCipherService } from '../../src/crypto/token-cipher.js';
import { testEnv } from './test-env.js';
import { loadTls } from './fixtures.js';
import { randomUUID } from 'node:crypto';

/** Collects every log line so tests can assert that secrets never appear. */
export class CapturingLogger implements LoggerService {
  readonly lines: string[] = [];
  private push(level: string, args: unknown[]) {
    this.lines.push(
      `${level} ${JSON.stringify(args, (_key, value: unknown) => (value instanceof Error ? { name: value.name, message: value.message, stack: value.stack } : value))}`,
    );
  }
  log(...args: unknown[]) {
    this.push('log', args);
  }
  error(...args: unknown[]) {
    this.push('error', args);
  }
  warn(...args: unknown[]) {
    this.push('warn', args);
  }
  debug(...args: unknown[]) {
    this.push('debug', args);
  }
  verbose(...args: unknown[]) {
    this.push('verbose', args);
  }
  fatal(...args: unknown[]) {
    this.push('fatal', args);
  }
}

export interface TestCollector {
  module: TestingModule;
  prisma: PrismaService;
  sync: ClusterSyncService;
  metrics: MetricsService;
  scheduler: SyncSchedulerService;
  locks: ClusterLockService;
  logger: CapturingLogger;
  /** Inserts a cluster directly (bypassing the API) and returns its id. */
  addCluster(input: {
    name: string;
    apiUrl: string;
    token: string;
    caFile?: string;
    caCertPem?: string;
    interval?: number;
  }): Promise<string>;
  close(): Promise<void>;
}

export async function createTestCollector(
  databaseUrl: string,
  overrides: Record<string, string> = {},
): Promise<TestCollector> {
  const env = testEnv({ DATABASE_URL: databaseUrl, ...overrides });
  const module = await Test.createTestingModule({
    imports: [
      ConfigModule,
      PrismaModule,
      CryptoModule,
      MetricsModule.forRoot('collector'),
      SyncModule,
    ],
  })
    .overrideProvider(ENV)
    .useValue(env)
    .compile();
  const logger = new CapturingLogger();
  module.useLogger(logger);
  const prisma = module.get(PrismaService);
  const cipher = module.get(TokenCipherService);
  return {
    module,
    prisma,
    sync: module.get(ClusterSyncService),
    metrics: module.get(MetricsService),
    scheduler: module.get(SyncSchedulerService),
    locks: module.get(ClusterLockService),
    logger,
    async addCluster({ name, apiUrl, token, caFile = 'test-ca.crt', caCertPem, interval = 900 }) {
      const id = randomUUID();
      const encrypted = cipher.encrypt(token, clusterTokenAad(id));
      await prisma.cluster.create({
        data: {
          id,
          name,
          displayName: name,
          apiUrl,
          caCertPem: caCertPem ?? loadTls(caFile),
          tokenCiphertext: encrypted.ciphertext,
          tokenIv: encrypted.iv,
          tokenAuthTag: encrypted.authTag,
          tokenKeyVersion: encrypted.keyVersion,
          tokenUpdatedAt: new Date(),
          syncIntervalSeconds: interval,
        },
      });
      return id;
    },
    async close() {
      await module.close();
    },
  };
}
