import { Inject, Injectable, Logger } from '@nestjs/common';
import type { HealthResponse } from '@vulnfleet/shared';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';
import { DatabaseHealthRepository } from './database-health.repository.js';

export class TimeoutError extends Error {
  constructor(ms: number) {
    super(`Timed out after ${ms} ms`);
    this.name = 'TimeoutError';
  }
}

export async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new TimeoutError(ms));
    }, ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

@Injectable()
export class HealthService {
  private readonly logger = new Logger(HealthService.name);

  constructor(
    @Inject(ENV) private readonly env: Env,
    @Inject(DatabaseHealthRepository) private readonly database: DatabaseHealthRepository,
  ) {}

  /** Liveness: the process is up. Never depends on the database or clusters. */
  live(): HealthResponse {
    return {
      status: 'up',
      checks: {},
      version: this.env.APP_VERSION,
      timestamp: new Date().toISOString(),
    };
  }

  /** Readiness: the process can serve requests (database reachable). */
  async ready(): Promise<HealthResponse> {
    const started = performance.now();
    let database: HealthResponse['checks'][string];
    try {
      await withTimeout(this.database.ping(), this.env.HEALTH_DB_TIMEOUT_MS);
      database = { status: 'up', durationMs: Math.round(performance.now() - started) };
    } catch (error) {
      this.logger.warn({ err: error }, 'Readiness check failed: database unreachable');
      database = {
        status: 'down',
        durationMs: Math.round(performance.now() - started),
        error: error instanceof TimeoutError ? 'timeout' : 'unreachable',
      };
    }
    return {
      status: database.status,
      checks: { database },
      version: this.env.APP_VERSION,
      timestamp: new Date().toISOString(),
    };
  }
}
