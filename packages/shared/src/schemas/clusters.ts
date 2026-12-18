import { z } from 'zod';
import { listQuerySchema, paginatedSchema } from './pagination.js';

/** DNS-label style slug, used in URLs. */
export const clusterNameSchema = z
  .string()
  .regex(
    /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/,
    'Must be 1-63 lowercase letters, digits, or hyphens, starting and ending with a letter or digit',
  );

export const clusterApiUrlSchema = z
  .string()
  .trim()
  .max(2048)
  .pipe(z.url({ protocol: /^https$/, error: 'Must be an https:// URL' }));

export const caCertPemSchema = z
  .string()
  .trim()
  .max(65_536)
  .regex(/-----BEGIN CERTIFICATE-----/, 'Must be a PEM-encoded certificate');

/** ServiceAccount token: write-only, never returned by the API. */
export const clusterTokenSchema = z
  .string()
  .trim()
  .min(20, 'Token is too short')
  .max(16_384, 'Token is too long')
  .regex(/^\S+$/, 'Token must not contain whitespace');

export const syncIntervalSecondsSchema = z.number().int().min(60).max(86_400);

export const createClusterSchema = z.strictObject({
  name: clusterNameSchema,
  displayName: z.string().trim().min(1).max(100),
  apiUrl: clusterApiUrlSchema,
  caCertPem: caCertPemSchema,
  token: clusterTokenSchema,
  syncIntervalSeconds: syncIntervalSecondsSchema.default(900),
  enabled: z.boolean().default(true),
});

export const updateClusterSchema = z
  .strictObject({
    displayName: z.string().trim().min(1).max(100),
    apiUrl: clusterApiUrlSchema,
    caCertPem: caCertPemSchema,
    syncIntervalSeconds: syncIntervalSecondsSchema,
    enabled: z.boolean(),
  })
  .partial()
  .refine((value) => Object.keys(value).length > 0, 'At least one field is required');

export const updateClusterTokenSchema = z.strictObject({ token: clusterTokenSchema });

export const syncStatusSchema = z.enum(['RUNNING', 'SUCCESS', 'PARTIAL', 'FAILED']);

/**
 * SBOM listing of a cluster (docs/adr/0021): AVAILABLE when the last SBOM stage listed
 * everything, UNAVAILABLE on HTTP 403 (RBAC) or 404 (CRD), FAILED on other errors (the
 * previous SBOMs are kept). Null until the first sync with SBOM enabled.
 */
export const sbomStatusSchema = z.enum(['AVAILABLE', 'UNAVAILABLE', 'FAILED']);
export type SbomStatus = z.infer<typeof sbomStatusSchema>;

/**
 * Exposed secret listing of a cluster (docs/adr/0023), with the same meaning as the SBOM
 * status. Null until the first sync with exposed secrets enabled.
 */
export const secretStatusSchema = z.enum(['AVAILABLE', 'UNAVAILABLE', 'FAILED']);
export type SecretStatus = z.infer<typeof secretStatusSchema>;

/**
 * Config audit listing of a cluster (docs/adr/0024), with the same meaning as the SBOM
 * status. Null until the first sync with config audit enabled.
 */
export const configAuditStatusSchema = z.enum(['AVAILABLE', 'UNAVAILABLE', 'FAILED']);
export type ConfigAuditStatus = z.infer<typeof configAuditStatusSchema>;

export const clusterSchema = z.object({
  id: z.uuid(),
  name: clusterNameSchema,
  displayName: z.string(),
  apiUrl: z.string(),
  caCertPem: z.string(),
  caCertFingerprintSha256: z.string(),
  caCertNotAfter: z.iso.datetime(),
  tokenUpdatedAt: z.iso.datetime(),
  syncIntervalSeconds: z.number().int(),
  enabled: z.boolean(),
  syncRequestedAt: z.iso.datetime().nullable(),
  lastSyncStartedAt: z.iso.datetime().nullable(),
  lastSyncFinishedAt: z.iso.datetime().nullable(),
  lastSuccessfulSyncAt: z.iso.datetime().nullable(),
  lastSyncStatus: syncStatusSchema.nullable(),
  lastSyncError: z.string().nullable(),
  lastSyncDurationMs: z.number().int().nullable(),
  reportCount: z.number().int(),
  findingCount: z.number().int(),
  sbomStatus: sbomStatusSchema.nullable().default(null),
  sbomError: z.string().nullable().default(null),
  sbomSyncedAt: z.iso.datetime().nullable().default(null),
  sbomReportCount: z.number().int().default(0),
  secretStatus: secretStatusSchema.nullable().default(null),
  secretError: z.string().nullable().default(null),
  secretSyncedAt: z.iso.datetime().nullable().default(null),
  secretReportCount: z.number().int().default(0),
  configAuditStatus: configAuditStatusSchema.nullable().default(null),
  configAuditError: z.string().nullable().default(null),
  configAuditSyncedAt: z.iso.datetime().nullable().default(null),
  configAuditReportCount: z.number().int().default(0),
  /** True when the last successful sync is older than 3 sync intervals (or never happened). */
  stale: z.boolean(),
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});

export const clusterListQuerySchema = listQuerySchema(
  ['name', 'displayName', 'createdAt', 'lastSuccessfulSyncAt'],
  'name',
).extend({
  q: z.string().trim().max(100).optional(),
  enabled: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
});

export const clusterListSchema = paginatedSchema(clusterSchema);

export const syncRunSchema = z.object({
  id: z.uuid(),
  clusterId: z.uuid(),
  trigger: z.enum(['schedule', 'manual']),
  status: syncStatusSchema,
  startedAt: z.iso.datetime(),
  finishedAt: z.iso.datetime().nullable(),
  durationMs: z.number().int().nullable(),
  pages: z.number().int(),
  reportsSeen: z.number().int(),
  reportsWritten: z.number().int(),
  reportsUnchanged: z.number().int(),
  reportsSkipped: z.number().int(),
  reportsDeleted: z.number().int(),
  findingsWritten: z.number().int(),
  errorMessage: z.string().nullable(),
  /** SBOM stage; its failure never changes status (docs/adr/0021). */
  sbomStatus: sbomStatusSchema.nullable().default(null),
  sbomReportsSeen: z.number().int().default(0),
  sbomReportsWritten: z.number().int().default(0),
  sbomReportsDeleted: z.number().int().default(0),
  sbomError: z.string().nullable().default(null),
  /** Exposed secret stage; its failure never changes status (docs/adr/0023). */
  secretStatus: secretStatusSchema.nullable().default(null),
  secretReportsSeen: z.number().int().default(0),
  secretReportsWritten: z.number().int().default(0),
  secretReportsDeleted: z.number().int().default(0),
  secretError: z.string().nullable().default(null),
  /** Config audit stage; its failure never changes status (docs/adr/0024). */
  configAuditStatus: configAuditStatusSchema.nullable().default(null),
  configAuditReportsSeen: z.number().int().default(0),
  configAuditReportsWritten: z.number().int().default(0),
  configAuditReportsDeleted: z.number().int().default(0),
  configAuditError: z.string().nullable().default(null),
});

export const syncRunListQuerySchema = listQuerySchema(['startedAt'], '-startedAt');
export const syncRunListSchema = paginatedSchema(syncRunSchema);

export const connectionTestStatusSchema = z.enum(['PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED']);

export const connectionTestCheckSchema = z.object({
  name: z.string(),
  ok: z.boolean(),
  message: z.string(),
});

export const connectionTestSchema = z.object({
  id: z.uuid(),
  clusterId: z.uuid(),
  status: connectionTestStatusSchema,
  requestedAt: z.iso.datetime(),
  startedAt: z.iso.datetime().nullable(),
  finishedAt: z.iso.datetime().nullable(),
  durationMs: z.number().int().nullable(),
  message: z.string().nullable(),
  checks: z.array(connectionTestCheckSchema),
});

export type CreateClusterInput = z.infer<typeof createClusterSchema>;
export type UpdateClusterInput = z.infer<typeof updateClusterSchema>;
export type UpdateClusterTokenInput = z.infer<typeof updateClusterTokenSchema>;
export type ClusterDto = z.infer<typeof clusterSchema>;
export type ClusterListQuery = z.infer<typeof clusterListQuerySchema>;
export type SyncStatus = z.infer<typeof syncStatusSchema>;
export type SyncRunDto = z.infer<typeof syncRunSchema>;
export type SyncRunListQuery = z.infer<typeof syncRunListQuerySchema>;
export type ConnectionTestDto = z.infer<typeof connectionTestSchema>;
export type ConnectionTestCheck = z.infer<typeof connectionTestCheckSchema>;
