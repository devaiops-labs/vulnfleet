import { z } from 'zod';
import { configAuditStatusSchema } from './clusters.js';
import { severitySchema } from './dashboard.js';
import { listQuerySchema, paginatedSchema } from './pagination.js';

/**
 * Config Audit area (docs/adr/0024): the configuration checks the Trivy Operator ran on the
 * Kubernetes resources of the clusters in scope (ConfigAuditReports and
 * ClusterConfigAuditReports). A finding is one failed check of one resource (a
 * misconfiguration). The same scope, superseded reports, and namespace exclusions as the
 * vulnerability area apply; cluster-scoped resources (namespace '') need a whole-cluster grant.
 */

const uuid = z.uuid();
const namespaceFilter = z
  .string()
  .max(63)
  .regex(/^([a-z0-9]([-a-z0-9]*[a-z0-9])?)?$/, 'Must be a namespace name');
const searchQuery = z.string().trim().max(200);

/**
 * Severities of failed checks, most severe first. Every severity is shown: the counted
 * severities and suppressions of the vulnerability settings are about CVEs.
 */
export const CONFIG_AUDIT_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;

export const configAuditSeverityCountsSchema = z.object({
  CRITICAL: z.number().int().min(0),
  HIGH: z.number().int().min(0),
  MEDIUM: z.number().int().min(0),
  LOW: z.number().int().min(0),
  UNKNOWN: z.number().int().min(0),
});
export type ConfigAuditSeverityCounts = z.infer<typeof configAuditSeverityCountsSchema>;

/** "CRITICAL,HIGH" -> ['CRITICAL', 'HIGH']. */
const severityListSchema = z
  .string()
  .transform((value) => value.split(',').filter(Boolean))
  .pipe(z.array(severitySchema).max(CONFIG_AUDIT_SEVERITIES.length));

/** Whether a resource lives in a namespace or is cluster-scoped (ClusterRole, Node...). */
export const configAuditScopeSchema = z.enum(['NAMESPACED', 'CLUSTER']);
export type ConfigAuditScope = z.infer<typeof configAuditScopeSchema>;

// ─── Status ──────────────────────────────────────────────────────

export const configAuditClusterStatusSchema = z.object({
  id: uuid,
  name: z.string(),
  displayName: z.string(),
  /** Null until the first sync with config audit enabled. */
  status: configAuditStatusSchema.nullable(),
  error: z.string().nullable(),
  syncedAt: z.iso.datetime().nullable(),
  reports: z.number().int().min(0),
});
export type ConfigAuditClusterStatus = z.infer<typeof configAuditClusterStatusSchema>;

export const configAuditStatusResponseSchema = z.object({
  /** CONFIG_AUDIT_ENABLED: when false the Config Audit area is hidden and its routes answer 404. */
  enabled: z.boolean(),
  /** Clusters in scope and the state of their config audit listing. */
  clusters: z.array(configAuditClusterStatusSchema),
});
export type ConfigAuditStatusResponse = z.infer<typeof configAuditStatusResponseSchema>;

// ─── Filters ─────────────────────────────────────────────────────

export const configAuditFilterSchema = z.object({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
  severity: severityListSchema.optional(),
  category: z.string().trim().min(1).max(128).optional(),
  checkId: z.string().trim().min(1).max(256).optional(),
  /** Kind of the audited resource (Deployment, Role, Service...). */
  kind: z.string().trim().min(1).max(128).optional(),
  /** Report id: the checks of one resource. */
  resourceId: uuid.optional(),
  /** Check, title, message, or resource name. */
  q: searchQuery.optional(),
});
export type ConfigAuditFilter = z.infer<typeof configAuditFilterSchema>;

/** Location filters of the overview and of the filter options. */
export const configAuditLocationQuerySchema = z.object({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
});
export type ConfigAuditLocationQuery = z.infer<typeof configAuditLocationQuerySchema>;

/**
 * The config audit report of one namespace of one cluster (GET
 * /api/v1/config-audit/report.pdf, docs/adr/0022): both are required.
 */
export const configAuditReportQuerySchema = z.object({
  clusterId: uuid,
  namespace: namespaceFilter.min(1, 'Select a namespace'),
});
export type ConfigAuditReportQuery = z.infer<typeof configAuditReportQuerySchema>;

// ─── Overview ────────────────────────────────────────────────────

export const configAuditOverviewSchema = z.object({
  totals: z.object({
    /** Failed checks: one check that failed on one resource. */
    failedChecks: z.number().int().min(0),
    /** Distinct checks that failed at least once. */
    checks: z.number().int().min(0),
    /** Resources (current reports) with at least one failed check. */
    resources: z.number().int().min(0),
    /** Resources audited, with or without failed checks. */
    scannedResources: z.number().int().min(0),
    /** Namespaces with at least one failed check (cluster-scoped resources not included). */
    namespaces: z.number().int().min(0),
    /** Clusters with at least one failed check. */
    clusters: z.number().int().min(0),
  }),
  bySeverity: configAuditSeverityCountsSchema,
  /** Kinds of the audited resources, most failed checks first, at most 10. */
  byKind: z.array(
    z.object({
      kind: z.string(),
      resources: z.number().int().min(0),
      failedChecks: z.number().int().min(0),
    }),
  ),
  /** Checks that failed on the most resources (most severe first), at most 10. */
  topChecks: z.array(
    z.object({
      checkId: z.string(),
      title: z.string(),
      category: z.string(),
      severity: severitySchema,
      resources: z.number().int().min(0),
    }),
  ),
  /** Resources with the most failed checks (most criticals first), at most 5. */
  topResources: z.array(
    z.object({
      id: uuid,
      clusterId: uuid,
      clusterName: z.string(),
      namespace: z.string(),
      kind: z.string(),
      name: z.string(),
      failedChecks: z.number().int().min(0),
      bySeverity: configAuditSeverityCountsSchema,
    }),
  ),
  /** Namespaces with the most failed checks (most criticals first), at most 10. */
  topNamespaces: z.array(
    z.object({
      clusterId: uuid,
      clusterName: z.string(),
      namespace: z.string(),
      failedChecks: z.number().int().min(0),
      bySeverity: configAuditSeverityCountsSchema,
    }),
  ),
});
export type ConfigAuditOverview = z.infer<typeof configAuditOverviewSchema>;

// ─── Findings ────────────────────────────────────────────────────

export const CONFIG_AUDIT_FINDING_SORT_FIELDS = [
  'severity',
  'checkId',
  'category',
  'namespace',
  'resourceKind',
  'resourceName',
] as const;

export const configAuditFindingListQuerySchema = listQuerySchema(
  CONFIG_AUDIT_FINDING_SORT_FIELDS,
  '-severity',
).extend(configAuditFilterSchema.shape);
export type ConfigAuditFindingListQuery = z.infer<typeof configAuditFindingListQuerySchema>;

export const configAuditFindingExportQuerySchema = configAuditFindingListQuerySchema.omit({
  page: true,
  pageSize: true,
});
export type ConfigAuditFindingExportQuery = z.infer<typeof configAuditFindingExportQuerySchema>;

export const configAuditFindingSchema = z.object({
  id: z.string(),
  severity: severitySchema,
  /** Trivy check id, e.g. KSV001. */
  checkId: z.string(),
  title: z.string(),
  description: z.string(),
  category: z.string(),
  /** What failed, one message per line. */
  messages: z.string(),
  remediation: z.string(),
  resourceId: uuid,
  clusterId: uuid,
  clusterName: z.string(),
  /** '' for cluster-scoped resources. */
  namespace: z.string(),
  scope: configAuditScopeSchema,
  resourceKind: z.string(),
  resourceName: z.string(),
  /** When Trivy last audited the resource (report updateTimestamp). */
  scannedAt: z.iso.datetime(),
});
export type ConfigAuditFindingDto = z.infer<typeof configAuditFindingSchema>;
export const configAuditFindingListSchema = paginatedSchema(configAuditFindingSchema);

/** Counters of the Findings list: every match of the filters, not just one page. */
export const configAuditFindingTotalsSchema = z.object({
  failedChecks: z.number().int().min(0),
  checks: z.number().int().min(0),
  resources: z.number().int().min(0),
  bySeverity: configAuditSeverityCountsSchema,
});
export type ConfigAuditFindingTotals = z.infer<typeof configAuditFindingTotalsSchema>;

/** Categories, checks, and resource kinds that occur in scope, for the filters. */
export const configAuditFilterOptionsSchema = z.object({
  categories: z.array(z.string()),
  checks: z.array(z.object({ checkId: z.string(), title: z.string() })),
  kinds: z.array(z.string()),
  /** Namespaces with config audit reports (of the selected cluster), whatever the namespace filter. */
  namespaces: z.array(z.object({ clusterId: uuid, namespace: z.string() })),
});
export type ConfigAuditFilterOptions = z.infer<typeof configAuditFilterOptionsSchema>;

// ─── Resources ───────────────────────────────────────────────────

export const CONFIG_AUDIT_RESOURCE_SORT_FIELDS = [
  'severity',
  'resourceName',
  'resourceKind',
  'namespace',
  'failedChecks',
  'scannedAt',
] as const;

export const configAuditResourceListQuerySchema = listQuerySchema(
  CONFIG_AUDIT_RESOURCE_SORT_FIELDS,
  '-severity',
).extend({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
  kind: z.string().trim().min(1).max(128).optional(),
  /** With at least one failed check ("true"), or every audited resource (default). */
  failing: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
  q: searchQuery.optional(),
});
export type ConfigAuditResourceListQuery = z.infer<typeof configAuditResourceListQuerySchema>;

export const configAuditResourceSchema = z.object({
  /** Report id. */
  id: uuid,
  clusterId: uuid,
  clusterName: z.string(),
  /** '' for cluster-scoped resources. */
  namespace: z.string(),
  scope: configAuditScopeSchema,
  resourceKind: z.string(),
  resourceName: z.string(),
  failedChecks: z.number().int().min(0),
  /** Checks that passed, when the operator reports them (0 otherwise). */
  passedChecks: z.number().int().min(0),
  bySeverity: configAuditSeverityCountsSchema,
  scanner: z.string().nullable(),
  scannedAt: z.iso.datetime(),
});
export type ConfigAuditResourceDto = z.infer<typeof configAuditResourceSchema>;
export const configAuditResourceListSchema = paginatedSchema(configAuditResourceSchema);
