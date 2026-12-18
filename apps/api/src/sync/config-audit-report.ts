import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { TrivyResource } from '../k8s/cluster-client.js';
import {
  clip,
  normalizeSeverity,
  workloadKeyOf,
  type ReportKey,
  type SeverityValue,
} from './trivy-report.js';

/**
 * Zod schema for ConfigAuditReport and ClusterConfigAuditReport
 * (aquasecurity.github.io/v1alpha1, docs/adr/0024): the results of the configuration checks
 * the Trivy Operator ran on one Kubernetes resource (a workload, a Role, a Service...).
 * Unknown fields are tolerated and optional fields may be missing or null, so newer operator
 * versions keep working.
 */
const optionalText = z.string().nullish();
const countSchema = z.number().int().min(0).nullish();

export const configAuditCheckSchema = z.looseObject({
  checkID: z.string().trim().min(1).max(256),
  title: optionalText,
  description: optionalText,
  category: optionalText,
  severity: optionalText,
  success: z.boolean().nullish(),
  messages: z.array(z.string().nullish()).nullish(),
  remediation: optionalText,
});

export const configAuditReportSchema = z.looseObject({
  metadata: z.looseObject({
    name: z.string().min(1).max(253),
    namespace: z.string().max(63).nullish(),
    uid: z.string().max(64).nullish(),
    resourceVersion: z.string().max(64).nullish(),
    labels: z.record(z.string(), z.string()).nullish(),
    ownerReferences: z
      .array(z.looseObject({ kind: z.string().nullish(), name: z.string().nullish() }))
      .nullish(),
  }),
  report: z.looseObject({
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
    checks: z.array(configAuditCheckSchema).nullish(),
  }),
});

export type ConfigAuditResource = Extract<
  TrivyResource,
  'configauditreports' | 'clusterconfigauditreports'
>;

/** Failed checks kept per report; the rest are dropped (and counted) to bound rows. */
export const MAX_CHECKS_PER_REPORT = 2_000;
/** Longest stored text of the messages of one check, and of its description. */
const MAX_MESSAGES_LENGTH = 8_192;
const MAX_DESCRIPTION_LENGTH = 4_096;

export interface NormalizedConfigCheck {
  checkId: string;
  title: string;
  description: string;
  category: string;
  severity: SeverityValue;
  /** One message per line. */
  messages: string;
  remediation: string;
}

export interface NormalizedConfigAuditReport {
  scope: 'NAMESPACED' | 'CLUSTER';
  /** '' for cluster-scoped reports. */
  namespace: string;
  name: string;
  uid: string;
  resourceVersion: string;
  /** Hash of the whole report: unchanged reports are not rewritten. */
  contentHash: string;
  resourceKind: string;
  resourceName: string;
  resourceNamespace: string;
  workloadKey: string;
  scannerName: string;
  scannerVersion: string;
  /** Failed checks by severity. */
  counts: Record<SeverityValue, number>;
  /** Failed checks (misconfigurations). Passed checks are only counted. */
  checks: NormalizedConfigCheck[];
  passedChecks: number;
  reportUpdatedAt: Date;
  /** Failed checks repeated verbatim in the report, dropped. */
  duplicateChecks: number;
  /** Failed checks beyond MAX_CHECKS_PER_REPORT, dropped. */
  droppedChecks: number;
  /** Failed checks whose severity was not recognized and was stored as UNKNOWN. */
  unknownSeverities: number;
}

export type ConfigAuditParseResult =
  | { ok: true; report: NormalizedConfigAuditReport }
  | { ok: false; key: ReportKey | undefined; issues: string[] };

const LABEL_KIND = 'trivy-operator.resource.kind';
const LABEL_NAME = 'trivy-operator.resource.name';
const LABEL_NAMESPACE = 'trivy-operator.resource.namespace';

function extractKey(item: unknown, clusterScoped: boolean): ReportKey | undefined {
  if (!item || typeof item !== 'object') return undefined;
  const metadata = (item as { metadata?: unknown }).metadata;
  if (!metadata || typeof metadata !== 'object') return undefined;
  const { name, namespace } = metadata as { name?: unknown; namespace?: unknown };
  if (typeof name !== 'string' || name.length === 0) return undefined;
  if (clusterScoped) return { namespace: '', name };
  return typeof namespace === 'string' && namespace.length > 0 ? { namespace, name } : undefined;
}

function messagesOf(messages: readonly (string | null | undefined)[] | null | undefined): string {
  const lines = (messages ?? [])
    .map((message) => (message ?? '').replace(/\s+/g, ' ').trim())
    .filter((message) => message.length > 0);
  const text = [...new Set(lines)].join('\n');
  return text.length > MAX_MESSAGES_LENGTH ? `${text.slice(0, MAX_MESSAGES_LENGTH - 1)}…` : text;
}

/** Validates and normalizes one ConfigAuditReport or ClusterConfigAuditReport. */
export function parseConfigAuditReport(
  item: unknown,
  resource: ConfigAuditResource,
): ConfigAuditParseResult {
  const clusterScoped = resource === 'clusterconfigauditreports';
  const parsed = configAuditReportSchema.safeParse(item);
  if (!parsed.success) {
    return {
      ok: false,
      key: extractKey(item, clusterScoped),
      issues: parsed.error.issues
        .slice(0, 5)
        .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.code}`),
    };
  }
  const { metadata, report } = parsed.data;
  const namespace = clusterScoped ? '' : (metadata.namespace ?? '');
  if (!clusterScoped && namespace === '') {
    return {
      ok: false,
      key: undefined,
      issues: ['metadata.namespace: Required for ConfigAuditReport'],
    };
  }
  const labels = metadata.labels ?? {};
  const owner = metadata.ownerReferences?.[0];

  const counts: Record<SeverityValue, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };
  const checks: NormalizedConfigCheck[] = [];
  const seen = new Set<string>();
  let passed = 0;
  let duplicates = 0;
  let dropped = 0;
  let unknownSeverities = 0;
  for (const entry of report.checks ?? []) {
    if (entry.success === true) {
      passed += 1;
      continue;
    }
    const messages = messagesOf(entry.messages);
    const identity = JSON.stringify([entry.checkID, messages]);
    if (seen.has(identity)) {
      duplicates += 1;
      continue;
    }
    if (checks.length >= MAX_CHECKS_PER_REPORT) {
      dropped += 1;
      continue;
    }
    seen.add(identity);
    const { severity, recognized } = normalizeSeverity(entry.severity);
    if (!recognized) unknownSeverities += 1;
    counts[severity] += 1;
    const checkId = clip(entry.checkID, 256) ?? 'unknown';
    checks.push({
      checkId,
      title: clip(entry.title, 512) ?? checkId,
      description: clip(entry.description, MAX_DESCRIPTION_LENGTH) ?? '',
      category: clip(entry.category, 128) ?? 'Other',
      severity,
      messages,
      remediation: clip(entry.remediation, MAX_DESCRIPTION_LENGTH) ?? '',
    });
  }

  const resourceKind = labels[LABEL_KIND] ?? owner?.kind ?? 'Unknown';
  const resourceName = labels[LABEL_NAME] ?? owner?.name ?? metadata.name;
  return {
    ok: true,
    report: {
      scope: clusterScoped ? 'CLUSTER' : 'NAMESPACED',
      namespace,
      name: metadata.name,
      uid: metadata.uid ?? '',
      resourceVersion: metadata.resourceVersion ?? '',
      contentHash: createHash('sha256')
        .update(JSON.stringify({ labels, owner: metadata.ownerReferences ?? null, report }))
        .digest('hex'),
      resourceKind,
      resourceName,
      resourceNamespace: clusterScoped ? '' : (labels[LABEL_NAMESPACE] ?? namespace),
      workloadKey: workloadKeyOf(resourceKind, resourceName),
      scannerName: clip(report.scanner?.name, 128) ?? 'Trivy',
      scannerVersion: clip(report.scanner?.version, 128) ?? '',
      counts,
      checks,
      passedChecks: passed,
      reportUpdatedAt: new Date(report.updateTimestamp),
      duplicateChecks: duplicates,
      droppedChecks: dropped,
      unknownSeverities,
    },
  };
}
