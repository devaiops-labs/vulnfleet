import { z } from 'zod';

const booleanFromString = z.enum(['true', 'false']).transform((value) => value === 'true');

const KEYS_MISSING =
  'Required. For local development run "pnpm setup:env" (writes a random key to .env); ' +
  'otherwise set "v1:<32 random bytes in base64>" (see .env.example)';

/** https everywhere; plain http only for loopback development hosts. */
export function isAllowedIssuer(issuer: string): boolean {
  const url = new URL(issuer);
  if (url.protocol === 'https:') return true;
  const host = url.hostname.toLowerCase();
  return (
    url.protocol === 'http:' &&
    (host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1')
  );
}

export const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
    APP_VERSION: z.string().min(1).default('0.0.0-dev'),
    HOST: z.string().min(1).default('0.0.0.0'),
    API_PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    COLLECTOR_HEALTH_PORT: z.coerce.number().int().min(1).max(65535).default(3001),
    DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }).describe('PostgreSQL connection string'),
    DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
    HEALTH_DB_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(2_000),
    /**
     * "session": local accounts and, when enabled in the portal, single sign-on. "dev": every request
     * is a platform admin (development only; refused in production).
     */
    AUTH_MODE: z
      .enum(['session', 'dev', 'oidc'])
      .default('session')
      // "oidc" was the Phase 0-2 name of the session mode; still accepted.
      .transform((value) => (value === 'oidc' ? 'session' : value)),
    /** Browser-facing origin of the portal, e.g. https://vulnfleet.example.com. */
    PUBLIC_URL: z
      .url({ protocol: /^https?$/ })
      .transform((value) => new URL(value).origin)
      .optional(),
    LOCAL_LOGIN_ENABLED: booleanFromString.default(true),
    SESSION_IDLE_MINUTES: z.coerce.number().int().min(1).max(1_440).default(30),
    SESSION_ABSOLUTE_HOURS: z.coerce.number().int().min(1).max(168).default(12),
    /** Secure cookies (with the __Host- prefix). false only for plain-HTTP development. */
    SESSION_COOKIE_SECURE: booleanFromString.default(true),
    LOGIN_MAX_FAILURES: z.coerce.number().int().min(1).max(100).default(5),
    LOGIN_LOCK_MINUTES: z.coerce.number().int().min(1).max(1_440).default(15),
    /**
     * Deprecated in 0.3.0: single sign-on is configured in System > Settings > Single sign
     * on (docs/adr/0017). When set, the OIDC_* values are imported once at api startup.
     */
    OIDC_ENABLED: booleanFromString.default(false),
    OIDC_ISSUER_URL: z.url({ protocol: /^https?$/ }).optional(),
    OIDC_CLIENT_ID: z.string().min(1).optional(),
    OIDC_CLIENT_SECRET: z.string().min(1).optional(),
    OIDC_DISPLAY_NAME: z.string().min(1).max(64).default('Single sign-on'),
    OIDC_SCOPES: z.string().min(1).default('openid profile email'),
    /** Removed in 0.3.0 and ignored (a warning is logged): promote users in System > Users. */
    BOOTSTRAP_ADMIN_SUBS: z
      .string()
      .optional()
      .transform((value) => (value?.trim() ? value.trim() : undefined)),
    API_DOCS_ENABLED: booleanFromString.default(true),
    /** Serve Prometheus metrics at /metrics (api and collector ports). */
    METRICS_ENABLED: booleanFromString.default(true),
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(10).default(1),
    COLLECTOR_TICK_SECONDS: z.coerce.number().int().min(1).max(3_600).default(15),
    /**
     * Comma-separated "version:base64key" pairs; each key is 32 random bytes.
     * Generate one with: node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
     */
    TOKEN_ENCRYPTION_KEYS: z
      .string({ error: KEYS_MISSING })
      .min(1, { error: KEYS_MISSING })
      .transform((value, ctx) => {
        const keys = new Map<string, Buffer>();
        for (const entry of value.split(',')) {
          const separator = entry.indexOf(':');
          const version = entry.slice(0, separator).trim();
          const key = Buffer.from(entry.slice(separator + 1).trim(), 'base64');
          if (separator < 1 || !/^[a-zA-Z0-9_-]{1,32}$/.test(version) || key.length !== 32) {
            ctx.addIssue({
              code: 'custom',
              message: 'Each entry must be "version:base64key" with a 32-byte key',
            });
            return keys; // refused: an issue was added
          }
          if (keys.has(version)) {
            ctx.addIssue({ code: 'custom', message: `Duplicate key version "${version}"` });
            return keys; // refused: an issue was added
          }
          keys.set(version, key);
        }
        return keys;
      }),
    TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION: z.string().min(1),
    /** Development only: allow cluster API URLs on loopback (e.g. kind). Refused in production. */
    CLUSTER_URL_ALLOW_LOOPBACK: booleanFromString.default(false),
    SYNC_CONCURRENCY: z.coerce.number().int().min(1).max(64).default(4),
    SYNC_PAGE_SIZE: z.coerce.number().int().min(1).max(500).default(100),
    SYNC_REQUEST_TIMEOUT_MS: z.coerce.number().int().min(1_000).max(300_000).default(30_000),
    SYNC_MAX_RETRIES: z.coerce.number().int().min(0).max(10).default(3),
    SYNC_RETRY_BASE_DELAY_MS: z.coerce.number().int().min(10).max(60_000).default(1_000),
    /**
     * SBOM reports of the Trivy Operator (docs/adr/0021): listed by the collector and shown in
     * the portal. Off: nothing is listed and the SBOM area is hidden.
     */
    SBOM_ENABLED: booleanFromString.default(true),
    /** Page size of the SBOM listing: one SbomReport can be close to 1.5 MB. */
    SYNC_SBOM_PAGE_SIZE: z.coerce.number().int().min(1).max(100).default(10),
    /**
     * Exposed secret reports of the Trivy Operator (docs/adr/0023): listed by the collector
     * (with SYNC_PAGE_SIZE) and shown in the portal. Off: nothing is listed and the Exposed
     * Secrets area is hidden.
     */
    SECRETS_ENABLED: booleanFromString.default(true),
    /**
     * Config audit reports of the Trivy Operator (docs/adr/0024): listed by the collector
     * (with SYNC_PAGE_SIZE) after the exposed secrets and shown in the portal. Off: nothing is
     * listed and the Config Audit area is hidden.
     */
    CONFIG_AUDIT_ENABLED: booleanFromString.default(true),
    SYNC_MAX_RESPONSE_BYTES: z.coerce
      .number()
      .int()
      .min(1_048_576)
      .max(1_073_741_824)
      .default(67_108_864),
    /** Largest CSV export, in rows; larger requests are refused with 422. */
    EXPORT_MAX_ROWS: z.coerce.number().int().min(1).max(5_000_000).default(200_000),
    /** Largest findings report sent by email, in rows; larger requests are refused with 422. */
    EMAIL_REPORT_MAX_ROWS: z.coerce.number().int().min(1).max(200_000).default(20_000),
    /** Largest CSV attachment of an emailed report, in bytes. */
    EMAIL_REPORT_MAX_BYTES: z.coerce.number().int().min(65_536).max(52_428_800).default(10_485_760),
    /** Reports one user may email per hour (across api replicas). */
    EMAIL_REPORTS_PER_HOUR: z.coerce.number().int().min(1).max(1_000).default(20),
    RETENTION_DAILY_STATS_DAYS: z.coerce.number().int().min(1).max(3_650).default(400),
    RETENTION_DAILY_CVES_DAYS: z.coerce.number().int().min(1).max(3_650).default(90),
    RETENTION_SYNC_RUNS_DAYS: z.coerce.number().int().min(1).max(3_650).default(30),
    RETENTION_AUDIT_DAYS: z.coerce.number().int().min(1).max(3_650).default(365),
  })
  .superRefine((env, ctx) => {
    if (env.NODE_ENV === 'production' && env.AUTH_MODE === 'dev') {
      ctx.addIssue({
        code: 'custom',
        path: ['AUTH_MODE'],
        message: 'AUTH_MODE=dev is not allowed when NODE_ENV=production',
      });
    }
    if (env.NODE_ENV === 'production' && env.CLUSTER_URL_ALLOW_LOOPBACK) {
      ctx.addIssue({
        code: 'custom',
        path: ['CLUSTER_URL_ALLOW_LOOPBACK'],
        message: 'CLUSTER_URL_ALLOW_LOOPBACK=true is not allowed when NODE_ENV=production',
      });
    }
    if (env.NODE_ENV === 'production' && !env.SESSION_COOKIE_SECURE) {
      ctx.addIssue({
        code: 'custom',
        path: ['SESSION_COOKIE_SECURE'],
        message: 'SESSION_COOKIE_SECURE=false is not allowed when NODE_ENV=production',
      });
    }
    if (env.AUTH_MODE === 'session') {
      if (!env.PUBLIC_URL && (env.NODE_ENV === 'production' || env.OIDC_ENABLED)) {
        ctx.addIssue({
          code: 'custom',
          path: ['PUBLIC_URL'],
          message: 'Required in production and when OIDC_ENABLED=true',
        });
      }
    }
    if (env.OIDC_ENABLED) {
      for (const name of ['OIDC_ISSUER_URL', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET'] as const) {
        if (!env[name]) {
          ctx.addIssue({
            code: 'custom',
            path: [name],
            message: 'Required when OIDC_ENABLED=true',
          });
        }
      }
      if (env.OIDC_ISSUER_URL && !isAllowedIssuer(env.OIDC_ISSUER_URL)) {
        ctx.addIssue({
          code: 'custom',
          path: ['OIDC_ISSUER_URL'],
          message: 'Must use https (http is accepted only for localhost and *.localhost)',
        });
      }
      if (!env.OIDC_SCOPES.split(' ').includes('openid')) {
        ctx.addIssue({ code: 'custom', path: ['OIDC_SCOPES'], message: 'Must include "openid"' });
      }
    }
    // Zod still runs this refinement when a field above failed, with the raw value:
    // only check the active version once the keys were parsed.
    const keys: unknown = env.TOKEN_ENCRYPTION_KEYS;
    if (keys instanceof Map && !keys.has(env.TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION)) {
      ctx.addIssue({
        code: 'custom',
        path: ['TOKEN_ENCRYPTION_ACTIVE_KEY_VERSION'],
        message: 'Must be one of the versions in TOKEN_ENCRYPTION_KEYS',
      });
    }
  });

export type Env = z.infer<typeof envSchema>;

export class InvalidConfigurationError extends Error {
  constructor(public readonly issues: readonly string[]) {
    super(`Invalid configuration:\n${issues.map((issue) => `  - ${issue}`).join('\n')}`);
    this.name = 'InvalidConfigurationError';
  }
}

/**
 * Parses and validates the process environment. Values are never echoed back
 * in error messages, only variable names and the reason, so secrets cannot leak.
 */
export function loadEnv(source: NodeJS.ProcessEnv = process.env): Env {
  const result = envSchema.safeParse(source);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => {
      const name = issue.path.join('.') || '(root)';
      return `${name}: ${issue.message}`;
    });
    throw new InvalidConfigurationError(issues);
  }
  return result.data;
}
