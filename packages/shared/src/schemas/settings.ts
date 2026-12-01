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

export const createSuppressionSchema = z.strictObject({
  vulnerabilityId: vulnerabilityIdInput,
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
