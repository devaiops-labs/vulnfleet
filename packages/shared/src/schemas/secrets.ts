import { z } from 'zod';
import { secretStatusSchema } from './clusters.js';
import { severitySchema } from './dashboard.js';
import { listQuerySchema, paginatedSchema } from './pagination.js';

/**
 * Exposed secrets area (docs/adr/0023): passwords, keys, and tokens that the Trivy Operator
 * found in plaintext files of the images that run in the clusters in scope
 * (ExposedSecretReports). The same scope, superseded reports, and namespace exclusions as
 * the vulnerability area apply. The value of a secret is never stored or shown: `match` is
 * the line Trivy reported, masked again by the collector.
 */

const uuid = z.uuid();
const namespaceFilter = z
  .string()
  .max(63)
  .regex(/^([a-z0-9]([-a-z0-9]*[a-z0-9])?)?$/, 'Must be a namespace name');
const searchQuery = z.string().trim().max(200);

/**
 * Severities of exposed secrets, most severe first. The CRD allows these four; anything else
 * is stored as UNKNOWN. Every severity is shown: the counted severities of the vulnerability
 * settings do not apply to secrets.
 */
export const SECRET_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;

export const secretSeverityCountsSchema = z.object({
  CRITICAL: z.number().int().min(0),
  HIGH: z.number().int().min(0),
  MEDIUM: z.number().int().min(0),
  LOW: z.number().int().min(0),
  UNKNOWN: z.number().int().min(0),
});
export type SecretSeverityCounts = z.infer<typeof secretSeverityCountsSchema>;

/** "CRITICAL,HIGH" -> ['CRITICAL', 'HIGH']. */
const severityListSchema = z
  .string()
  .transform((value) => value.split(',').filter(Boolean))
  .pipe(z.array(severitySchema).max(SECRET_SEVERITIES.length));

// ─── Status ──────────────────────────────────────────────────────

export const secretClusterStatusSchema = z.object({
  id: uuid,
  name: z.string(),
  displayName: z.string(),
  /** Null until the first sync with exposed secrets enabled. */
  status: secretStatusSchema.nullable(),
  error: z.string().nullable(),
  syncedAt: z.iso.datetime().nullable(),
  reports: z.number().int().min(0),
});
export type SecretClusterStatus = z.infer<typeof secretClusterStatusSchema>;

export const secretStatusResponseSchema = z.object({
  /** SECRETS_ENABLED: when false the Exposed Secrets area is hidden and its routes answer 404. */
  enabled: z.boolean(),
  /** Clusters in scope and the state of their exposed secret listing. */
  clusters: z.array(secretClusterStatusSchema),
});
export type SecretStatusResponse = z.infer<typeof secretStatusResponseSchema>;

// ─── Filters ─────────────────────────────────────────────────────

export const secretFilterSchema = z.object({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
  severity: severityListSchema.optional(),
  category: z.string().trim().min(1).max(128).optional(),
  ruleId: z.string().trim().min(1).max(256).optional(),
  imageId: uuid.optional(),
  /** Rule, title, file, workload, or image. */
  q: searchQuery.optional(),
});
export type SecretFilter = z.infer<typeof secretFilterSchema>;

/** Location filters of the overview and of the filter options. */
export const secretLocationQuerySchema = z.object({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
});
export type SecretLocationQuery = z.infer<typeof secretLocationQuerySchema>;

/**
 * The exposed secrets report of one namespace of one cluster (GET
 * /api/v1/secrets/report.pdf, docs/adr/0022): both are required.
 */
export const secretReportQuerySchema = z.object({
  clusterId: uuid,
  namespace: namespaceFilter.min(1, 'Select a namespace'),
});
export type SecretReportQuery = z.infer<typeof secretReportQuerySchema>;

// ─── Overview ────────────────────────────────────────────────────

export const secretOverviewSchema = z.object({
  totals: z.object({
    /** Exposed secrets: one rule match in one file of one image of a workload. */
    secrets: z.number().int().min(0),
    /** Distinct rules that matched. */
    rules: z.number().int().min(0),
    /** Images with at least one exposed secret. */
    images: z.number().int().min(0),
    /** Workloads (current reports) with at least one exposed secret. */
    workloads: z.number().int().min(0),
    /** Workloads scanned for secrets, with or without findings. */
    scannedWorkloads: z.number().int().min(0),
    /** Namespaces with at least one exposed secret. */
    namespaces: z.number().int().min(0),
    /** Clusters with at least one exposed secret. */
    clusters: z.number().int().min(0),
  }),
  bySeverity: secretSeverityCountsSchema,
  /** Rule categories (AWS, GitHub, Generic...), most frequent first, at most 10. */
  byCategory: z.array(z.object({ category: z.string(), secrets: z.number().int().min(0) })),
  /** Rules that matched most, at most 10. */
  topRules: z.array(
    z.object({
      ruleId: z.string(),
      title: z.string(),
      category: z.string(),
      severity: severitySchema,
      secrets: z.number().int().min(0),
      images: z.number().int().min(0),
    }),
  ),
  /** Images with the most exposed secrets, at most 5. */
  topImages: z.array(
    z.object({
      id: uuid,
      reference: z.string(),
      secrets: z.number().int().min(0),
      workloads: z.number().int().min(0),
      bySeverity: secretSeverityCountsSchema,
    }),
  ),
  /** Namespaces with the most exposed secrets (most criticals first), at most 10. */
  topNamespaces: z.array(
    z.object({
      clusterId: uuid,
      clusterName: z.string(),
      namespace: z.string(),
      secrets: z.number().int().min(0),
      bySeverity: secretSeverityCountsSchema,
    }),
  ),
});
export type SecretOverview = z.infer<typeof secretOverviewSchema>;

// ─── Findings ────────────────────────────────────────────────────

export const SECRET_FINDING_SORT_FIELDS = [
  'severity',
  'ruleId',
  'category',
  'target',
  'namespace',
  'resourceName',
  'image',
] as const;

export const secretFindingListQuerySchema = listQuerySchema(
  SECRET_FINDING_SORT_FIELDS,
  '-severity',
).extend(secretFilterSchema.shape);
export type SecretFindingListQuery = z.infer<typeof secretFindingListQuerySchema>;

export const secretFindingExportQuerySchema = secretFindingListQuerySchema.omit({
  page: true,
  pageSize: true,
});
export type SecretFindingExportQuery = z.infer<typeof secretFindingExportQuerySchema>;

export const secretFindingSchema = z.object({
  id: z.string(),
  severity: severitySchema,
  /** Trivy rule id, e.g. aws-access-key-id. */
  ruleId: z.string(),
  title: z.string(),
  category: z.string(),
  /** File in the image where the secret was found. */
  target: z.string(),
  /** The matching line with the secret masked ("*"), never the value itself. */
  match: z.string(),
  clusterId: uuid,
  clusterName: z.string(),
  namespace: z.string(),
  resourceKind: z.string(),
  resourceName: z.string(),
  containerName: z.string(),
  imageId: uuid,
  image: z.string(),
  digest: z.string(),
  /** When Trivy last scanned the workload (report updateTimestamp). */
  scannedAt: z.iso.datetime(),
});
export type SecretFindingDto = z.infer<typeof secretFindingSchema>;
export const secretFindingListSchema = paginatedSchema(secretFindingSchema);

/** Counters of the Exposed secrets list: every match of the filters, not just one page. */
export const secretFindingTotalsSchema = z.object({
  secrets: z.number().int().min(0),
  rules: z.number().int().min(0),
  images: z.number().int().min(0),
  workloads: z.number().int().min(0),
  bySeverity: secretSeverityCountsSchema,
});
export type SecretFindingTotals = z.infer<typeof secretFindingTotalsSchema>;

/** Categories and rules that occur in scope, for the filters. */
export const secretFilterOptionsSchema = z.object({
  categories: z.array(z.string()),
  rules: z.array(z.object({ ruleId: z.string(), title: z.string() })),
});
export type SecretFilterOptions = z.infer<typeof secretFilterOptionsSchema>;

// ─── Images ──────────────────────────────────────────────────────

export const SECRET_IMAGE_SORT_FIELDS = [
  'severity',
  'reference',
  'secrets',
  'workloads',
  'scannedAt',
] as const;

export const secretImageListQuerySchema = listQuerySchema(
  SECRET_IMAGE_SORT_FIELDS,
  '-severity',
).extend({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
  q: searchQuery.optional(),
});
export type SecretImageListQuery = z.infer<typeof secretImageListQuerySchema>;

export const secretImageSchema = z.object({
  /** Image id, shared with the vulnerability area (/images/:id). */
  id: uuid,
  reference: z.string(),
  registry: z.string(),
  repository: z.string(),
  tag: z.string(),
  digest: z.string(),
  secrets: z.number().int().min(0),
  bySeverity: secretSeverityCountsSchema,
  rules: z.number().int().min(0),
  workloads: z.number().int().min(0),
  clusters: z.number().int().min(0),
  scanner: z.string().nullable(),
  scannedAt: z.iso.datetime(),
});
export type SecretImageDto = z.infer<typeof secretImageSchema>;
export const secretImageListSchema = paginatedSchema(secretImageSchema);
