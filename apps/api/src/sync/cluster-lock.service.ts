import { Inject, Injectable } from '@nestjs/common';
import pg from 'pg';
import { ENV } from '../config/config.module.js';
import type { Env } from '../config/env.js';

/** First key of the two-key advisory lock: a constant namespace for Vulnfleet syncs. */
const LOCK_NAMESPACE = 0x56_46_53_59; // "VFSY"

export type LockOutcome<T> = { acquired: true; result: T } | { acquired: false };

/**
 * Per-cluster PostgreSQL advisory lock held on a dedicated connection outside the
 * Prisma pool (docs/adr/0004). If the process dies, the connection closes and
 * PostgreSQL releases the lock.
 */
@Injectable()
export class ClusterLockService {
  constructor(@Inject(ENV) private readonly env: Env) {}

  async withClusterLock<T>(clusterId: string, work: () => Promise<T>): Promise<LockOutcome<T>> {
    const client = new pg.Client({
      connectionString: this.env.DATABASE_URL,
      application_name: 'vulnfleet-collector-lock',
      connectionTimeoutMillis: 5_000,
    });
    await client.connect();
    try {
      const { rows } = await client.query<{ locked: boolean }>(
        'SELECT pg_try_advisory_lock($1::int, hashtext($2)) AS locked',
        [LOCK_NAMESPACE, clusterId],
      );
      if (!rows[0]?.locked) return { acquired: false };
      try {
        return { acquired: true, result: await work() };
      } finally {
        await client.query('SELECT pg_advisory_unlock($1::int, hashtext($2))', [
          LOCK_NAMESPACE,
          clusterId,
        ]);
      }
    } finally {
      await client.end();
    }
  }
}
