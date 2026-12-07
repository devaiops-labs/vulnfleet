import { z } from 'zod';
import { listQuerySchema, paginatedSchema } from './pagination.js';
import { syncStatusSchema } from './clusters.js';

/**
 * Severities, most severe first (also their display order). Sorting by "-severity"
 * (the default) lists the most severe first.
 */
export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;
export const severitySchema = z.enum(SEVERITIES);
export type Severity = z.infer<typeof severitySchema>;

export const severityCountsSchema = z.object({
  CRITICAL: z.number().int().min(0),
  HIGH: z.number().int().min(0),
  MEDIUM: z.number().int().min(0),
  LOW: z.number().int().min(0),
  UNKNOWN: z.number().int().min(0),
});
export type SeverityCounts = z.infer<typeof severityCountsSchema>;

/** Totals of a set of reports. `occurrences` = findings (one CVE in one package of one image). */
export const vulnerabilityTotalsSchema = z.object({
  occurrences: z.number().int().min(0),
  uniqueVulnerabilities: z.number().int().min(0),
  fixable: z.number().int().min(0),
  bySeverity: severityCountsSchema,
});
export type VulnerabilityTotals = z.infer<typeof vulnerabilityTotalsSchema>;

const uuid = z.uuid();
/** Kubernetes namespace name, or '' for cluster-scoped reports. */
const namespaceFilter = z
  .string()
  .max(63)
  .regex(/^([a-z0-9]([-a-z0-9]*[a-z0-9])?)?$/, 'Must be a namespace name');

/** "CRITICAL,HIGH" -> ['CRITICAL', 'HIGH']. */
const severityListSchema = z
  .string()
  .transform((value) => value.split(',').filter(Boolean))
  .pipe(z.array(severitySchema).max(SEVERITIES.length));

const booleanQuery = z.enum(['true', 'false']).transform((value) => value === 'true');

/** Free-text search: CVE id, package, image, or workload name. */
const searchQuery = z.string().trim().max(200);

/** Filters shared by every dashboard query. Out-of-scope values simply match nothing. */
export const dashboardFilterSchema = z.object({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
  severity: severityListSchema.optional(),
  fixable: booleanQuery.optional(),
  q: searchQuery.optional(),
});
export type DashboardFilter = z.infer<typeof dashboardFilterSchema>;

// ─── Overview ────────────────────────────────────────────────────

export const clusterSummarySchema = z.object({
  id: uuid,
  name: z.string(),
  displayName: z.string(),
  lastSuccessfulSyncAt: z.iso.datetime().nullable(),
  lastSyncStatus: syncStatusSchema.nullable(),
  stale: z.boolean(),
  reports: z.number().int().min(0),
  namespaces: z.number().int().min(0),
  totals: vulnerabilityTotalsSchema,
});
export type ClusterSummary = z.infer<typeof clusterSummarySchema>;

export const namespaceRankingSchema = z.object({
  clusterId: uuid,
  clusterName: z.string(),
  namespace: z.string(),
  occurrences: z.number().int().min(0),
  bySeverity: severityCountsSchema,
});

export const overviewSchema = z.object({
  totals: vulnerabilityTotalsSchema,
  reports: z.number().int().min(0),
  images: z.number().int().min(0),
  clusters: z.array(clusterSummarySchema),
  /** Most affected namespaces: most criticals first, then highs, and so on. */
  topNamespaces: z.array(namespaceRankingSchema),
});
export type Overview = z.infer<typeof overviewSchema>;

/** Overview of one cluster instead of the whole fleet in scope. */
export const overviewQuerySchema = z.object({ clusterId: uuid.optional() });
export type OverviewQuery = z.infer<typeof overviewQuerySchema>;

// ─── Namespaces ──────────────────────────────────────────────────

export const namespaceSummarySchema = z.object({
  clusterId: uuid,
  /** '' groups the cluster-scoped reports (nodes, control plane). */
  namespace: z.string(),
  reports: z.number().int().min(0),
  images: z.number().int().min(0),
  totals: vulnerabilityTotalsSchema,
});
export type NamespaceSummary = z.infer<typeof namespaceSummarySchema>;

export const clusterDashboardSchema = z.object({
  cluster: clusterSummarySchema,
  namespaces: z.array(namespaceSummarySchema),
});
export type ClusterDashboard = z.infer<typeof clusterDashboardSchema>;

// ─── Findings ────────────────────────────────────────────────────

export const FINDING_SORT_FIELDS = [
  'severity',
  'vulnerabilityId',
  'packageName',
  'namespace',
  'resourceName',
  'score',
] as const;

export const findingListQuerySchema = listQuerySchema(FINDING_SORT_FIELDS, '-severity').extend({
  ...dashboardFilterSchema.shape,
  vulnerabilityId: z.string().trim().min(1).max(200).optional(),
  imageId: uuid.optional(),
});
export type FindingListQuery = z.infer<typeof findingListQuerySchema>;

/** Same filters as the list, without pagination: the export streams everything in scope. */
export const findingExportQuerySchema = findingListQuerySchema.omit({ page: true, pageSize: true });
export type FindingExportQuery = z.infer<typeof findingExportQuerySchema>;

export const findingSchema = z.object({
  id: z.string(),
  clusterId: uuid,
  clusterName: z.string(),
  namespace: z.string(),
  resourceKind: z.string(),
  resourceName: z.string(),
  containerName: z.string(),
  imageId: uuid,
  image: z.string(),
  vulnerabilityId: z.string(),
  title: z.string().nullable(),
  severity: severitySchema,
  score: z.number().nullable(),
  packageName: z.string(),
  /** purl type (rpm, deb, maven, npm, golang...) or, without a purl, Trivy's package type. */
  packageEcosystem: z.string().nullable(),
  packagePurl: z.string().nullable(),
  installedVersion: z.string(),
  fixedVersion: z.string().nullable(),
  hasFix: z.boolean(),
  /** Trivy's scan target (file or layer); often empty for OS packages. */
  target: z.string().nullable(),
  primaryLink: z.string().nullable(),
  publishedAt: z.iso.datetime().nullable(),
  lastModifiedAt: z.iso.datetime().nullable(),
  /** Image operating system, e.g. "redhat 9.9". */
  os: z.string().nullable(),
  /** When Trivy last scanned the workload (report updateTimestamp). */
  scannedAt: z.iso.datetime(),
});
export type FindingDto = z.infer<typeof findingSchema>;
export const findingListSchema = paginatedSchema(findingSchema);

// ─── Vulnerabilities (CVE search) ────────────────────────────────

export const VULNERABILITY_SORT_FIELDS = [
  'severity',
  'id',
  'occurrences',
  'clusters',
  'images',
  'score',
] as const;

export const vulnerabilityListQuerySchema = listQuerySchema(
  VULNERABILITY_SORT_FIELDS,
  '-severity',
).extend(dashboardFilterSchema.shape);
export type VulnerabilityListQuery = z.infer<typeof vulnerabilityListQuerySchema>;

export const vulnerabilitySummarySchema = z.object({
  id: z.string(),
  title: z.string().nullable(),
  /** Most severe rating seen in scope. */
  severity: severitySchema,
  score: z.number().nullable(),
  fixable: z.boolean(),
  occurrences: z.number().int().min(0),
  clusters: z.number().int().min(0),
  namespaces: z.number().int().min(0),
  images: z.number().int().min(0),
  /** Affected package names in scope (first few, alphabetically) and how many there are. */
  packages: z.array(z.string()),
  packageCount: z.number().int().min(0),
  /** Installed and fixed versions seen in scope (first few, alphabetically). */
  installedVersions: z.array(z.string()),
  fixedVersions: z.array(z.string()),
  primaryLink: z.string().nullable(),
  publishedAt: z.iso.datetime().nullable(),
});
export type VulnerabilitySummary = z.infer<typeof vulnerabilitySummarySchema>;
export const vulnerabilityListSchema = paginatedSchema(vulnerabilitySummarySchema);

/**
 * Counters of the Vulnerabilities page: every vulnerability matching the filters (not just
 * one page). Each one is counted once, under its most severe rating in scope, as in the list.
 */
export const vulnerabilityListTotalsSchema = z.object({
  uniqueVulnerabilities: z.number().int().min(0),
  /** Unique vulnerabilities by their most severe rating; the values add up to the total. */
  bySeverity: severityCountsSchema,
  /** Unique vulnerabilities with a fixed version in at least one occurrence. */
  fixable: z.number().int().min(0),
  /** Findings behind them (one vulnerability in one package of one workload). */
  occurrences: z.number().int().min(0),
});
export type VulnerabilityListTotals = z.infer<typeof vulnerabilityListTotalsSchema>;

export const affectedPackageSchema = z.object({
  packageName: z.string(),
  packageEcosystem: z.string().nullable(),
  installedVersion: z.string(),
  fixedVersion: z.string().nullable(),
  occurrences: z.number().int().min(0),
  images: z.number().int().min(0),
  clusters: z.number().int().min(0),
});
export type AffectedPackage = z.infer<typeof affectedPackageSchema>;

export const vulnerabilityDetailSchema = vulnerabilitySummarySchema.extend({
  description: z.string().nullable(),
  lastModifiedAt: z.iso.datetime().nullable(),
  /** One row per package and installed/fixed version pair, in scope. */
  affectedPackages: z.array(affectedPackageSchema),
  affected: z.array(
    z.object({
      clusterId: uuid,
      clusterName: z.string(),
      namespace: z.string(),
      occurrences: z.number().int().min(0),
      images: z.number().int().min(0),
      fixable: z.boolean(),
    }),
  ),
});
export type VulnerabilityDetail = z.infer<typeof vulnerabilityDetailSchema>;

// ─── Images ──────────────────────────────────────────────────────

export const IMAGE_SORT_FIELDS = ['severity', 'reference', 'occurrences', 'workloads'] as const;

export const imageListQuerySchema = listQuerySchema(IMAGE_SORT_FIELDS, '-severity').extend(
  dashboardFilterSchema.shape,
);
export type ImageListQuery = z.infer<typeof imageListQuerySchema>;

export const imageSummarySchema = z.object({
  id: uuid,
  reference: z.string(),
  registry: z.string(),
  repository: z.string(),
  tag: z.string(),
  digest: z.string(),
  /** Operating system reported by Trivy, e.g. "redhat 9.9"; null when not an OS image. */
  os: z.string().nullable(),
  /** True when Trivy reports the OS release as end of service life. */
  osEosl: z.boolean(),
  /** Scanner of the most recent report, e.g. "Trivy 0.69.3". */
  scanner: z.string().nullable(),
  /** Most recent scan of this image in scope. */
  scannedAt: z.iso.datetime().nullable(),
  workloads: z.number().int().min(0),
  clusters: z.number().int().min(0),
  totals: vulnerabilityTotalsSchema,
});
export type ImageSummary = z.infer<typeof imageSummarySchema>;
export const imageListSchema = paginatedSchema(imageSummarySchema);

/**
 * Counters of the Images page: every image matching the filters (not just one page) and
 * the vulnerabilities they carry together. `totals.bySeverity` counts occurrences.
 */
export const imageListTotalsSchema = z.object({
  images: z.number().int().min(0),
  workloads: z.number().int().min(0),
  totals: vulnerabilityTotalsSchema,
});
export type ImageListTotals = z.infer<typeof imageListTotalsSchema>;

// ─── Trends ──────────────────────────────────────────────────────

export const trendQuerySchema = z.object({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
  days: z.coerce.number().int().min(1).max(400).default(30),
});
export type TrendQuery = z.infer<typeof trendQuerySchema>;

export const trendPointSchema = z.object({
  date: z.iso.date(),
  occurrences: z.number().int().min(0),
  fixable: z.number().int().min(0),
  /** Null when the day's CVE set is past its retention (shorter than the counts'). */
  uniqueVulnerabilities: z.number().int().min(0).nullable(),
  bySeverity: severityCountsSchema,
});
export type TrendPoint = z.infer<typeof trendPointSchema>;

export const trendSchema = z.object({
  from: z.iso.date(),
  to: z.iso.date(),
  /** One point per day that has data; days without a snapshot are absent, not zero. */
  points: z.array(trendPointSchema),
});
export type Trend = z.infer<typeof trendSchema>;

// ─── Filter options ──────────────────────────────────────────────

export const filterOptionsSchema = z.object({
  clusters: z.array(z.object({ id: uuid, name: z.string(), displayName: z.string() })),
  namespaces: z.array(z.object({ clusterId: uuid, namespace: z.string() })),
});
export type FilterOptions = z.infer<typeof filterOptionsSchema>;
