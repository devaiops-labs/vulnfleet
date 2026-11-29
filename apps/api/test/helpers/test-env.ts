import { randomBytes } from 'node:crypto';
import { loadEnv, type Env } from '../../src/config/env.js';

/** Random keys per test run: nothing secret is committed. */
const KEY_V1 = randomBytes(32).toString('base64');
const KEY_V2 = randomBytes(32).toString('base64');

export const TEST_KEYS = { v1: KEY_V1, v2: KEY_V2 };

export function testEnv(overrides: Record<string, string> = {}): Env {
  return loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'fatal',
    DATABASE_URL: 'postgresql://unused:unused@127.0.0.1:1/unused',
    HEALTH_DB_TIMEOUT_MS: '1000',
    TOKEN_ENCRYPTION_KEYS: `v1:${KEY_V1}`,
    TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION: 'v1',
    AUTH_MODE: 'dev',
    CLUSTER_URL_ALLOW_LOOPBACK: 'true',
    SYNC_REQUEST_TIMEOUT_MS: '2000',
    SYNC_RETRY_BASE_DELAY_MS: '10',
    SYNC_MAX_RETRIES: '2',
    ...overrides,
  });
}
