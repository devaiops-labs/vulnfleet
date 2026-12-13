import { z } from 'zod';
import { sbomStatusSchema } from './clusters.js';
import { listQuerySchema, paginatedSchema } from './pagination.js';

/**
 * SBOM area (docs/adr/0021): components of the images that run in the clusters in scope,
 * from the SbomReports of the Trivy Operator. The same scope and namespace exclusions as
 * the vulnerability area apply.
 */

const uuid = z.uuid();
const namespaceFilter = z
  .string()
  .max(63)
  .regex(/^([a-z0-9]([-a-z0-9]*[a-z0-9])?)?$/, 'Must be a namespace name');
const searchQuery = z.string().trim().max(200);
const booleanQuery = z.enum(['true', 'false']).transform((value) => value === 'true');

/** Value of the license filter that matches components without any license. */
export const NO_LICENSE = '(none)';

// ─── Status ──────────────────────────────────────────────────────

export const sbomClusterStatusSchema = z.object({
  id: uuid,
  name: z.string(),
  displayName: z.string(),
  /** Null until the first sync with SBOM enabled. */
  status: sbomStatusSchema.nullable(),
  error: z.string().nullable(),
  syncedAt: z.iso.datetime().nullable(),
  reports: z.number().int().min(0),
});
export type SbomClusterStatus = z.infer<typeof sbomClusterStatusSchema>;

export const sbomStatusResponseSchema = z.object({
  /** SBOM_ENABLED: when false the SBOM area is hidden and its routes answer 404. */
  enabled: z.boolean(),
  /** Clusters in scope and the state of their SBOM listing. */
  clusters: z.array(sbomClusterStatusSchema),
});
export type SbomStatusResponse = z.infer<typeof sbomStatusResponseSchema>;

// ─── Filters ─────────────────────────────────────────────────────

export const sbomFilterSchema = z.object({
  clusterId: uuid.optional(),
  namespace: namespaceFilter.optional(),
  q: searchQuery.optional(),
});
export type SbomFilter = z.infer<typeof sbomFilterSchema>;

/**
 * The SBOM report of one namespace of one cluster (GET /api/v1/sbom/report.pdf,
 * docs/adr/0022): both are required; '' is the cluster-scoped reports.
 */
export const sbomReportQuerySchema = z.object({
  clusterId: uuid,
  namespace: namespaceFilter,
});
export type SbomReportQuery = z.infer<typeof sbomReportQuerySchema>;

// ─── Overview ────────────────────────────────────────────────────

/**
 * CycloneDX component types with a color of their own in charts (web and PDF), in the
 * fixed order of the categorical palette: a type keeps its color whatever the filters.
 * Other types are summed as "Other".
 */
export const SBOM_TYPE_ORDER = [
  'library',
  'operating-system',
  'application',
  'framework',
  'container',
  'file',
] as const;

export const sbomOverviewSchema = z.object({
  totals: z.object({
    /** Images with an SBOM in scope. */
    images: z.number().int().min(0),
    /** Workloads (current reports) behind them. */
    workloads: z.number().int().min(0),
    /** Clusters with at least one of those reports. */
    clusters: z.number().int().min(0).default(0),
    /** Components of those images: one per component, version, and image. */
    components: z.number().int().min(0),
    /** Distinct component names and versions. */
    uniqueComponents: z.number().int().min(0),
    /** Distinct licenses. */
    licenses: z.number().int().min(0),
  }),
  byType: z.array(z.object({ type: z.string(), components: z.number().int().min(0) })),
  /** Most frequent licenses (a component with two licenses counts under each). */
  byLicense: z.array(z.object({ license: z.string(), components: z.number().int().min(0) })),
  /** Components without any license. */
  withoutLicense: z.number().int().min(0),
  /** Components by ecosystem (purl type), most frequent first, at most 10. */
  byEcosystem: z
    .array(z.object({ ecosystem: z.string(), components: z.number().int().min(0) }))
    .default([]),
  /** Components found in the most images. */
  topComponents: z.array(
    z.object({
      name: z.string(),
      group: z.string().nullable(),
      /** purl types seen for this name (e.g. apk and deb). */
      ecosystems: z.array(z.string()),
      images: z.number().int().min(0),
      versions: z.number().int().min(0),
    }),
  ),
  /** Images with the most components, at most 5. */
  largestImages: z
    .array(
      z.object({
        id: uuid,
        reference: z.string(),
        components: z.number().int().min(0),
        workloads: z.number().int().min(0),
      }),
    )
    .default([]),
});
export type SbomOverview = z.infer<typeof sbomOverviewSchema>;

// ─── Components ──────────────────────────────────────────────────

export const SBOM_COMPONENT_SORT_FIELDS = [
  'name',
  'version',
  'type',
  'ecosystem',
  'image',
] as const;

export const sbomComponentListQuerySchema = listQuerySchema(
  SBOM_COMPONENT_SORT_FIELDS,
  'name',
).extend({
  ...sbomFilterSchema.shape,
  type: z.string().trim().min(1).max(64).optional(),
  ecosystem: z.string().trim().min(1).max(64).optional(),
  license: z.string().trim().min(1).max(512).optional(),
  imageId: uuid.optional(),
  /** Only components with (true) or without (false) a counted vulnerability. */
  vulnerable: booleanQuery.optional(),
});
export type SbomComponentListQuery = z.infer<typeof sbomComponentListQuerySchema>;

export const sbomComponentExportQuerySchema = sbomComponentListQuerySchema.omit({
  page: true,
  pageSize: true,
});
export type SbomComponentExportQuery = z.infer<typeof sbomComponentExportQuerySchema>;

export const sbomComponentSchema = z.object({
  id: z.string(),
  name: z.string(),
  group: z.string().nullable(),
  version: z.string(),
  /** CycloneDX type: library, operating-system, application, framework... */
  type: z.string(),
  /** purl type (npm, maven, deb...), '' without a purl. */
  ecosystem: z.string(),
  purl: z.string().nullable(),
  licenses: z.array(z.string()),
  imageId: uuid,
  image: z.string(),
  digest: z.string(),
  workloads: z.number().int().min(0),
  clusters: z.number().int().min(0),
  /**
   * Distinct vulnerabilities (counted, in scope) reported for this package name and
   * installed version in the same image.
   */
  vulnerabilities: z.number().int().min(0),
});
export type SbomComponentDto = z.infer<typeof sbomComponentSchema>;
export const sbomComponentListSchema = paginatedSchema(sbomComponentSchema);

// ─── Images ──────────────────────────────────────────────────────

export const SBOM_IMAGE_SORT_FIELDS = [
  'reference',
  'components',
  'workloads',
  'scannedAt',
] as const;

export const sbomImageListQuerySchema = listQuerySchema(
  SBOM_IMAGE_SORT_FIELDS,
  '-components',
).extend(sbomFilterSchema.shape);
export type SbomImageListQuery = z.infer<typeof sbomImageListQuerySchema>;

export const sbomImageSchema = z.object({
  /** Image id, shared with the vulnerability area (/images/:id). */
  id: uuid,
  reference: z.string(),
  registry: z.string(),
  repository: z.string(),
  tag: z.string(),
  digest: z.string(),
  os: z.string().nullable(),
  components: z.number().int().min(0),
  dependencies: z.number().int().min(0),
  licenses: z.number().int().min(0),
  workloads: z.number().int().min(0),
  clusters: z.number().int().min(0),
  specVersion: z.string().nullable(),
  scanner: z.string().nullable(),
  /** Size of the CycloneDX document, in bytes. */
  bomBytes: z.number().int().min(0),
  scannedAt: z.iso.datetime(),
});
export type SbomImageDto = z.infer<typeof sbomImageSchema>;
export const sbomImageListSchema = paginatedSchema(sbomImageSchema);
