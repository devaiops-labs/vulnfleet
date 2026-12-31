import { z } from 'zod';
import { SEVERITIES, severitySchema, type Severity } from './dashboard.js';

/**
 * Vulnerability settings (docs/adr/0015): which severities are counted, and CVE
 * suppressions. Both apply to every number, list, chart, and export in the portal.
 */

/** Counted severities on a fresh installation. */
export const DEFAULT_SEVERITIES: readonly Severity[] = ['CRITICAL', 'HIGH'];

/** Settings every signed-in user needs to render the dashboard. */
export const vulnerabilitySettingsSchema = z.object({
  /** Counted severities, most severe first. Never empty. */
  severities: z.array(severitySchema).min(1),
  /** Suppressions in force: their vulnerabilities are left out of every number. */
  activeSuppressions: z.number().int().min(0),
  /** Namespace exclusions: their namespaces are left out of every number. */
  namespaceExclusions: z.number().int().min(0).default(0),
  updatedAt: z.iso.datetime().nullable(),
});
export type VulnerabilitySettingsDto = z.infer<typeof vulnerabilitySettingsSchema>;

/** Sorts severities most severe first and removes repeats. */
export function normalizeSeverities(values: readonly Severity[]): Severity[] {
  return SEVERITIES.filter((severity) => values.includes(severity));
}

export const updateVulnerabilitySettingsSchema = z.strictObject({
  severities: z
    .array(severitySchema)
    .min(1, 'Select at least one severity')
    .max(SEVERITIES.length)
    .transform(normalizeSeverities),
});
export type UpdateVulnerabilitySettingsInput = z.infer<typeof updateVulnerabilitySettingsSchema>;

/** Admin view: the settings and whether the collector has applied them everywhere. */
export const adminVulnerabilitySettingsSchema = vulnerabilitySettingsSchema.extend({
  /** Clusters whose stored data does not reflect the current settings yet. */
  pendingClusters: z.number().int().min(0),
});
export type AdminVulnerabilitySettingsDto = z.infer<typeof adminVulnerabilitySettingsSchema>;

// ─── Suppressions ────────────────────────────────────────────────

/** Same shape as the vulnerability ids stored from reports (CVE-..., GHSA-..., ...). */
export const SUPPRESSION_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/;
/** Longest a suppression can last from now. */
export const SUPPRESSION_MAX_DAYS = 3 * 366;

const vulnerabilityIdInput = z
  .string()
  .trim()
  .regex(SUPPRESSION_ID_PATTERN, 'Must be a vulnerability id such as CVE-2024-1234');
const descriptionInput = z.string().trim().max(500);
const expiresAtInput = z.iso.datetime({ offset: true });

/** An empty text means "any", like null. */
const scopeText = (schema: z.ZodType<string>) =>
  z.preprocess(
    (value) => (typeof value === 'string' && value.trim() === '' ? null : value),
    schema.nullable().default(null),
  );

/**
 * Image a suppression is limited to: "registry/repository" (every tag) or
 * "registry/repository:tag", as the portal shows it. Digests are not accepted: they are
 * only shown for images without a tag.
 */
export const SUPPRESSION_IMAGE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]*$/;

export const createSuppressionSchema = z.strictObject({
  vulnerabilityId: vulnerabilityIdInput,
  /** Scope (docs/adr/0025): null is "any"; every value given must match. */
  clusterId: z.uuid().nullable().default(null),
  namespace: scopeText(
    z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/, 'Must be a namespace name such as payments'),
  ),
  image: scopeText(
    z
      .string()
      .trim()
      .max(500)
      .regex(
        SUPPRESSION_IMAGE_PATTERN,
        'Must be an image such as ghcr.io/acme/api or ghcr.io/acme/api:1.2',
      ),
  ),
  packageName: scopeText(z.string().trim().min(1).max(300)),
  expiresAt: expiresAtInput,
  description: descriptionInput
    .nullable()
    .default(null)
    .transform((value) => (value === '' ? null : value)),
});
export type CreateSuppressionInput = z.infer<typeof createSuppressionSchema>;

export const updateSuppressionSchema = z
  .strictObject({
    expiresAt: expiresAtInput,
    description: descriptionInput.nullable().transform((value) => (value === '' ? null : value)),
  })
  .partial()
  .refine((value) => Object.keys(value).length > 0, 'At least one field is required');
export type UpdateSuppressionInput = z.infer<typeof updateSuppressionSchema>;

export const suppressionSchema = z.object({
  id: z.uuid(),
  vulnerabilityId: z.string(),
  /** Scope: null is "any". All null: suppressed everywhere. */
  clusterId: z.uuid().nullable().default(null),
  clusterName: z.string().nullable().default(null),
  namespace: z.string().nullable().default(null),
  image: z.string().nullable().default(null),
  packageName: z.string().nullable().default(null),
  expiresAt: z.iso.datetime(),
  description: z.string().nullable(),
  /** False once expiresAt has passed: the vulnerability is counted again. */
  active: z.boolean(),
  createdAt: z.iso.datetime(),
  createdBy: z.string().nullable(),
  updatedAt: z.iso.datetime(),
});
export type SuppressionDto = z.infer<typeof suppressionSchema>;

export const SUPPRESSION_STATUSES = ['all', 'active', 'expired'] as const;

export const suppressionListQuerySchema = z.object({
  status: z.enum(SUPPRESSION_STATUSES).default('all'),
  q: z.string().trim().max(200).optional(),
});
export type SuppressionListQuery = z.infer<typeof suppressionListQuerySchema>;

export const suppressionListSchema = z.object({ items: z.array(suppressionSchema) });
export type SuppressionListDto = z.infer<typeof suppressionListSchema>;

// ─── Namespace exclusions (docs/adr/0018) ────────────────────────

/** A Kubernetes namespace name (RFC 1123 label). */
export const NAMESPACE_NAME_PATTERN = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

const namespaceNameInput = z
  .string()
  .trim()
  .toLowerCase()
  .regex(NAMESPACE_NAME_PATTERN, 'Must be a namespace name such as kube-system');

export const createNamespaceExclusionSchema = z.strictObject({
  /** null: the namespace is excluded in every cluster, including clusters added later. */
  clusterId: z.uuid().nullable().default(null),
  namespace: namespaceNameInput,
  description: descriptionInput
    .nullable()
    .default(null)
    .transform((value) => (value === '' ? null : value)),
});
export type CreateNamespaceExclusionInput = z.infer<typeof createNamespaceExclusionSchema>;

export const updateNamespaceExclusionSchema = z.strictObject({
  description: descriptionInput.nullable().transform((value) => (value === '' ? null : value)),
});
export type UpdateNamespaceExclusionInput = z.infer<typeof updateNamespaceExclusionSchema>;

export const namespaceExclusionSchema = z.object({
  id: z.uuid(),
  /** null: every cluster. */
  clusterId: z.uuid().nullable(),
  clusterName: z.string().nullable(),
  namespace: z.string(),
  description: z.string().nullable(),
  createdAt: z.iso.datetime(),
  createdBy: z.string().nullable(),
  updatedAt: z.iso.datetime(),
});
export type NamespaceExclusionDto = z.infer<typeof namespaceExclusionSchema>;

export const namespaceExclusionListQuerySchema = z.object({
  q: z.string().trim().max(200).optional(),
});
export type NamespaceExclusionListQuery = z.infer<typeof namespaceExclusionListQuerySchema>;

export const namespaceExclusionListSchema = z.object({
  items: z.array(namespaceExclusionSchema),
});
export type NamespaceExclusionListDto = z.infer<typeof namespaceExclusionListSchema>;
