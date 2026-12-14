import { createHash } from 'node:crypto';
import { z } from 'zod';
import {
  clip,
  normalizeSeverity,
  workloadKeyOf,
  type ReportKey,
  type SeverityValue,
} from './trivy-report.js';

/**
 * Zod schema for ExposedSecretReport (aquasecurity.github.io/v1alpha1, docs/adr/0023):
 * plaintext secrets the Trivy Operator found in the files of a container image. Unknown
 * fields are tolerated and optional fields may be missing or null, so newer operator
 * versions keep working. There is no cluster-scoped kind.
 */
const optionalText = z.string().nullish();
const countSchema = z.number().int().min(0).nullish();

export const exposedSecretSchema = z.looseObject({
  ruleID: z.string().trim().min(1).max(256),
  title: optionalText,
  category: optionalText,
  severity: optionalText,
  target: optionalText,
  match: optionalText,
});

export const exposedSecretReportSchema = z.looseObject({
  metadata: z.looseObject({
    name: z.string().min(1).max(253),
    namespace: z.string().min(1).max(63),
    uid: z.string().max(64).nullish(),
    resourceVersion: z.string().max(64).nullish(),
    labels: z.record(z.string(), z.string()).nullish(),
    ownerReferences: z
      .array(z.looseObject({ kind: z.string().nullish(), name: z.string().nullish() }))
      .nullish(),
  }),
  report: z.looseObject({
    artifact: z.looseObject({
      repository: z.string().min(1).max(1_024),
      tag: optionalText,
      digest: optionalText,
    }),
    registry: z.looseObject({ server: optionalText }).nullish(),
    scanner: z
      .looseObject({ name: optionalText, vendor: optionalText, version: optionalText })
      .nullish(),
    summary: z
      .looseObject({
        criticalCount: countSchema,
        highCount: countSchema,
        mediumCount: countSchema,
        lowCount: countSchema,
      })
      .nullish(),
    updateTimestamp: z.string().refine((value) => !Number.isNaN(Date.parse(value)), {
      error: 'Invalid timestamp',
    }),
    secrets: z.array(exposedSecretSchema).nullish(),
  }),
});

/** Secrets kept per report; the rest are dropped (and counted) to bound memory and rows. */
export const MAX_SECRETS_PER_REPORT = 10_000;
/** Longest stored match, after masking. */
export const MAX_MATCH_LENGTH = 512;

/** What replaces a secret value that the collector masks itself. */
export const SECRET_MASK = '********';

/** Trivy masks the secret in `match` with asterisks. */
const MASKED_BY_TRIVY = /\*{3,}/;
/** Runs of characters that look like key material: 16 or more, letters and digits mixed. */
const KEY_MATERIAL = /[A-Za-z0-9+/=_-]{16,}/g;
/** C0 and C1 control characters (terminal escapes, NUL, line breaks) become spaces. */
function withoutControls(text: string): string {
  let result = '';
  for (const char of text) {
    const code = char.charCodeAt(0);
    result += code <= 0x1f || (code >= 0x7f && code <= 0x9f) ? ' ' : char;
  }
  return result;
}

/**
 * The line Trivy reported, safe to store and show (docs/adr/0023). The secret value never
 * leaves the collector:
 * - when the line carries no Trivy mask (an old or misconfigured scanner), everything after
 *   the first "=" or ":" is replaced, or the whole line when there is neither;
 * - then any run of 16 or more letters and digits that mixes both (keys, tokens, hashes) is
 *   replaced, also next to a Trivy mask, in case the mask left part of a value visible;
 * - control characters become spaces and the result is at most MAX_MATCH_LENGTH long.
 */
export function maskSecretMatch(value: string | null | undefined): string {
  let text = withoutControls((value ?? '').slice(0, 4 * MAX_MATCH_LENGTH)).trim();
  if (text === '') return SECRET_MASK;
  if (!MASKED_BY_TRIVY.test(text)) {
    const at = text.search(/[=:]/);
    text = at === -1 ? SECRET_MASK : `${text.slice(0, at + 1)}${SECRET_MASK}`;
  }
  text = text.replace(KEY_MATERIAL, (token) =>
    /[A-Za-z]/.test(token) && /[0-9]/.test(token) ? SECRET_MASK : token,
  );
  return text.length > MAX_MATCH_LENGTH ? `${text.slice(0, MAX_MATCH_LENGTH - 1)}…` : text;
}

export interface NormalizedSecret {
  ruleId: string;
  title: string;
  category: string;
  severity: SeverityValue;
  target: string;
  /** Masked: see maskSecretMatch(). */
  match: string;
}

export interface NormalizedSecretReport {
  namespace: string;
  name: string;
  uid: string;
  resourceVersion: string;
  /** Hash of the whole report: unchanged reports are not rewritten. */
  contentHash: string;
  resourceKind: string;
  resourceName: string;
  workloadKey: string;
  resourceNamespace: string;
  containerName: string;
  image: { registry: string; repository: string; tag: string; digest: string };
  scannerName: string;
  scannerVersion: string;
  counts: Record<SeverityValue, number>;
  secrets: NormalizedSecret[];
  reportUpdatedAt: Date;
  /** Entries repeated verbatim in the report, dropped. */
  duplicateSecrets: number;
  /** Secrets beyond MAX_SECRETS_PER_REPORT, dropped. */
  droppedSecrets: number;
  /** Secrets whose severity was not recognized and was stored as UNKNOWN. */
  unknownSeverities: number;
}

export type SecretParseResult =
  | { ok: true; report: NormalizedSecretReport }
  | { ok: false; key: ReportKey | undefined; issues: string[] };

const LABEL_KIND = 'trivy-operator.resource.kind';
const LABEL_NAME = 'trivy-operator.resource.name';
const LABEL_NAMESPACE = 'trivy-operator.resource.namespace';
const LABEL_CONTAINER = 'trivy-operator.container.name';

function extractKey(item: unknown): ReportKey | undefined {
  if (!item || typeof item !== 'object') return undefined;
  const metadata = (item as { metadata?: unknown }).metadata;
  if (!metadata || typeof metadata !== 'object') return undefined;
  const { name, namespace } = metadata as { name?: unknown; namespace?: unknown };
  if (typeof name !== 'string' || name.length === 0) return undefined;
  return typeof namespace === 'string' && namespace.length > 0 ? { namespace, name } : undefined;
}

/**
 * Validates and normalizes one ExposedSecretReport. Validation issues name the path and the
 * rule only, never a value, so a secret cannot reach the logs through them.
 */
export function parseExposedSecretReport(item: unknown): SecretParseResult {
  const parsed = exposedSecretReportSchema.safeParse(item);
  if (!parsed.success) {
    return {
      ok: false,
      key: extractKey(item),
      issues: parsed.error.issues
        .slice(0, 5)
        .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.code}`),
    };
  }
  const { metadata, report } = parsed.data;
  const labels = metadata.labels ?? {};
  const owner = metadata.ownerReferences?.[0];

  const counts: Record<SeverityValue, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };
  const secrets: NormalizedSecret[] = [];
  const seen = new Set<string>();
  let duplicates = 0;
  let dropped = 0;
  let unknownSeverities = 0;
  for (const entry of report.secrets ?? []) {
    // The identity uses the reported line in memory only: two secrets of one rule in one
    // file stay two, even when their masked lines look the same.
    const identity = createHash('sha256')
      .update(JSON.stringify([entry.ruleID, entry.target ?? '', entry.match ?? '']))
      .digest('hex');
    if (seen.has(identity)) {
      duplicates += 1;
      continue;
    }
    if (secrets.length >= MAX_SECRETS_PER_REPORT) {
      dropped += 1;
      continue;
    }
    seen.add(identity);
    const { severity, recognized } = normalizeSeverity(entry.severity);
    if (!recognized) unknownSeverities += 1;
    counts[severity] += 1;
    const ruleId = clip(entry.ruleID, 256) ?? 'unknown';
    secrets.push({
      ruleId,
      title: clip(entry.title, 512) ?? ruleId,
      category: clip(entry.category, 128) ?? 'Other',
      severity,
      target: clip(entry.target, 1_024) ?? '',
      match: maskSecretMatch(entry.match),
    });
  }

  const resourceKind = labels[LABEL_KIND] ?? owner?.kind ?? 'Unknown';
  const resourceName = labels[LABEL_NAME] ?? owner?.name ?? metadata.name;
  return {
    ok: true,
    report: {
      namespace: metadata.namespace,
      name: metadata.name,
      uid: metadata.uid ?? '',
      resourceVersion: metadata.resourceVersion ?? '',
      contentHash: createHash('sha256')
        .update(JSON.stringify({ labels, owner: metadata.ownerReferences ?? null, report }))
        .digest('hex'),
      resourceKind,
      resourceName,
      workloadKey: workloadKeyOf(resourceKind, resourceName),
      resourceNamespace: labels[LABEL_NAMESPACE] ?? metadata.namespace,
      containerName: labels[LABEL_CONTAINER] ?? '',
      image: {
        registry: report.registry?.server?.trim() ?? '',
        repository: report.artifact.repository.trim(),
        tag: report.artifact.tag?.trim() ?? '',
        digest: report.artifact.digest?.trim() ?? '',
      },
      scannerName: clip(report.scanner?.name, 128) ?? 'Trivy',
      scannerVersion: clip(report.scanner?.version, 128) ?? '',
      counts,
      secrets,
      reportUpdatedAt: new Date(report.updateTimestamp),
      duplicateSecrets: duplicates,
      droppedSecrets: dropped,
      unknownSeverities,
    },
  };
}
