import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { TrivyResource } from '../k8s/cluster-client.js';

/**
 * Zod schemas for Trivy Operator reports (aquasecurity.github.io/v1alpha1).
 * Unknown fields are tolerated (loose objects) and optional fields may be missing
 * or null, so newer operator versions keep working.
 */
const optionalText = z.string().nullish();

export const trivyVulnerabilitySchema = z.looseObject({
  vulnerabilityID: z.string().trim().min(1).max(256),
  resource: z.string().max(1_024).nullish(),
  installedVersion: z.string().max(1_024).nullish(),
  fixedVersion: optionalText,
  severity: z.string().nullish(),
  score: z.number().nullish(),
  title: optionalText,
  description: optionalText,
  primaryLink: optionalText,
  publishedDate: optionalText,
  lastModifiedDate: optionalText,
  target: optionalText,
  class: optionalText,
  packageType: optionalText,
  packagePath: optionalText,
  packagePURL: optionalText,
});

const countSchema = z.number().int().min(0).nullish();

export const trivyReportSchema = z.looseObject({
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
    artifact: z.looseObject({
      repository: z.string().min(1).max(1_024),
      tag: optionalText,
      digest: optionalText,
    }),
    registry: z.looseObject({ server: optionalText }).nullish(),
    os: z
      .looseObject({ family: optionalText, name: optionalText, eosl: z.boolean().nullish() })
      .nullish(),
    scanner: z
      .looseObject({ name: optionalText, vendor: optionalText, version: optionalText })
      .nullish(),
    summary: z
      .looseObject({
        criticalCount: countSchema,
        highCount: countSchema,
        mediumCount: countSchema,
        lowCount: countSchema,
        unknownCount: countSchema,
      })
      .nullish(),
    updateTimestamp: z.string().refine((value) => !Number.isNaN(Date.parse(value)), {
      error: 'Invalid timestamp',
    }),
    vulnerabilities: z.array(trivyVulnerabilitySchema).nullish(),
  }),
});

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;
export type SeverityValue = (typeof SEVERITIES)[number];

export interface NormalizedFinding {
  vulnerabilityId: string;
  severity: SeverityValue;
  score: number | null;
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  hasFix: boolean;
  target: string | null;
  packageClass: string | null;
  packageType: string | null;
  packagePath: string | null;
  /** Package URL (purl), e.g. pkg:rpm/redhat/openssl@3.0.7; null unless it starts with "pkg:". */
  packagePurl: string | null;
}

export interface CatalogEntry {
  id: string;
  title: string | null;
  description: string | null;
  primaryLink: string | null;
  publishedAt: Date | null;
  lastModifiedAt: Date | null;
}

export interface NormalizedReport {
  scope: 'NAMESPACED' | 'CLUSTER';
  /** '' for cluster-scoped reports. */
  namespace: string;
  name: string;
  uid: string;
  resourceVersion: string;
  contentHash: string;
  resourceKind: string;
  resourceName: string;
  /** The workload across revisions: see workloadKeyOf(). */
  workloadKey: string;
  resourceNamespace: string;
  containerName: string;
  image: { registry: string; repository: string; tag: string; digest: string };
  osFamily: string | null;
  osName: string | null;
  osEosl: boolean | null;
  scannerName: string;
  scannerVersion: string;
  counts: Record<SeverityValue, number>;
  fixableCount: number;
  reportUpdatedAt: Date;
  findings: NormalizedFinding[];
  catalog: CatalogEntry[];
  /** Number of findings whose severity was not recognized and was stored as UNKNOWN. */
  unknownSeverities: number;
  /** Entries repeated verbatim in the report (same id, package, version, and location), dropped. */
  duplicateFindings: number;
}

export interface ReportKey {
  namespace: string;
  name: string;
}

export type ParseResult =
  | { ok: true; report: NormalizedReport }
  | { ok: false; key: ReportKey | undefined; issues: string[] };

const LABEL_KIND = 'trivy-operator.resource.kind';
const LABEL_NAME = 'trivy-operator.resource.name';
const LABEL_NAMESPACE = 'trivy-operator.resource.namespace';
const LABEL_CONTAINER = 'trivy-operator.container.name';

const MAX_TITLE = 1_024;
const MAX_DESCRIPTION = 32_768;

export function clip(value: string | null | undefined, max: number): string | null {
  if (value === null || value === undefined) return null;
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  return trimmed.length > max ? trimmed.slice(0, max) : trimmed;
}

/** Report links are untrusted: keep only absolute http(s) URLs. */
export function safeLink(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    const url = new URL(value.trim());
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.toString() : null;
  } catch {
    return null;
  }
}

/** Keeps a package URL only when it looks like one (the "pkg:" scheme). */
export function purl(value: string | null | undefined): string | null {
  const text = clip(value, 2_048);
  return text !== null && /^pkg:[a-z0-9.+-]+\//i.test(text) ? text : null;
}

function parseDate(value: string | null | undefined): Date | null {
  if (!value) return null;
  const time = Date.parse(value);
  return Number.isNaN(time) ? null : new Date(time);
}

/** pod-template-hash: rand.SafeEncodeString of a 32-bit hash (no vowels, no 0, 1, 3). */
const REPLICASET_SUFFIX = /-[bcdfghjklmnpqrstvwxz2456789]{5,10}$/;
/** Jobs created by a CronJob: "<cronjob>-<scheduled time in minutes>". */
const CRONJOB_JOB_SUFFIX = /-[0-9]{8,}$/;

/**
 * The workload a report belongs to across revisions. A Deployment rollout creates a new
 * ReplicaSet ("<deployment>-<pod-template-hash>") and the operator scans it under a new
 * report name, while the reports of older ReplicaSets stay until their TTL expires or the
 * ReplicaSet is deleted. Reports with the same key and container are revisions of one
 * workload; only the newest is current (docs/adr/0016). Keep in sync with the migration
 * 20261201120000_v0_2_vulnerability_settings.
 */
export function workloadKeyOf(kind: string, name: string): string {
  if (kind === 'ReplicaSet' && REPLICASET_SUFFIX.test(name)) {
    return name.replace(REPLICASET_SUFFIX, '');
  }
  if (kind === 'Job' && CRONJOB_JOB_SUFFIX.test(name)) return name.replace(CRONJOB_JOB_SUFFIX, '');
  return name;
}

export function normalizeSeverity(value: string | null | undefined): {
  severity: SeverityValue;
  recognized: boolean;
} {
  const upper = (value ?? '').trim().toUpperCase();
  return (SEVERITIES as readonly string[]).includes(upper)
    ? { severity: upper as SeverityValue, recognized: true }
    : { severity: 'UNKNOWN', recognized: false };
}

/** Best-effort identity of an item that failed validation, so it is not swept. */
function extractKey(item: unknown, resource: TrivyResource): ReportKey | undefined {
  if (!item || typeof item !== 'object') return undefined;
  const metadata = (item as { metadata?: unknown }).metadata;
  if (!metadata || typeof metadata !== 'object') return undefined;
  const { name, namespace } = metadata as { name?: unknown; namespace?: unknown };
  if (typeof name !== 'string' || name.length === 0) return undefined;
  if (resource === 'clustervulnerabilityreports') return { namespace: '', name };
  return typeof namespace === 'string' && namespace.length > 0 ? { namespace, name } : undefined;
}

export function parseTrivyReport(item: unknown, resource: TrivyResource): ParseResult {
  const parsed = trivyReportSchema.safeParse(item);
  if (!parsed.success) {
    return {
      ok: false,
      key: extractKey(item, resource),
      issues: parsed.error.issues
        .slice(0, 5)
        .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`),
    };
  }
  const { metadata, report } = parsed.data;
  const clusterScoped = resource === 'clustervulnerabilityreports';
  const namespace = clusterScoped ? '' : (metadata.namespace ?? '');
  if (!clusterScoped && namespace === '') {
    return {
      ok: false,
      key: undefined,
      issues: ['metadata.namespace: Required for VulnerabilityReport'],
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
  let fixableCount = 0;
  let unknownSeverities = 0;
  let duplicateFindings = 0;
  const seen = new Set<string>();
  const catalog = new Map<string, CatalogEntry>();
  const findings: NormalizedFinding[] = [];

  for (const vulnerability of report.vulnerabilities ?? []) {
    const { severity, recognized } = normalizeSeverity(vulnerability.severity);
    const fixedVersion = clip(vulnerability.fixedVersion, 1_024);
    const hasFix = fixedVersion !== null;
    const id = vulnerability.vulnerabilityID;
    const finding: NormalizedFinding = {
      vulnerabilityId: id,
      severity,
      score: vulnerability.score ?? null,
      packageName: clip(vulnerability.resource, 1_024) ?? '',
      installedVersion: clip(vulnerability.installedVersion, 1_024) ?? '',
      fixedVersion,
      hasFix,
      target: clip(vulnerability.target, 1_024),
      packageClass: clip(vulnerability.class, 128),
      packageType: clip(vulnerability.packageType, 128),
      packagePath: clip(vulnerability.packagePath, 2_048),
      packagePurl: purl(vulnerability.packagePURL),
    };
    // The same entry listed twice is one occurrence, not two.
    const identity = JSON.stringify([
      id,
      finding.packageName,
      finding.installedVersion,
      finding.fixedVersion,
      finding.target,
      finding.packagePath,
      finding.packagePurl,
    ]);
    if (seen.has(identity)) {
      duplicateFindings += 1;
      continue;
    }
    seen.add(identity);
    if (!recognized) unknownSeverities += 1;
    counts[severity] += 1;
    if (hasFix) fixableCount += 1;
    findings.push(finding);
    const existing = catalog.get(id);
    const entry: CatalogEntry = {
      id,
      title: existing?.title ?? clip(vulnerability.title, MAX_TITLE),
      description: existing?.description ?? clip(vulnerability.description, MAX_DESCRIPTION),
      primaryLink: existing?.primaryLink ?? safeLink(vulnerability.primaryLink),
      publishedAt: existing?.publishedAt ?? parseDate(vulnerability.publishedDate),
      lastModifiedAt: existing?.lastModifiedAt ?? parseDate(vulnerability.lastModifiedDate),
    };
    catalog.set(id, entry);
  }

  const resourceKind = labels[LABEL_KIND] ?? owner?.kind ?? 'Unknown';
  const resourceName = labels[LABEL_NAME] ?? owner?.name ?? metadata.name;

  const contentHash = createHash('sha256')
    .update(JSON.stringify({ labels, owner: metadata.ownerReferences ?? null, report }))
    .digest('hex');

  return {
    ok: true,
    report: {
      scope: clusterScoped ? 'CLUSTER' : 'NAMESPACED',
      namespace,
      name: metadata.name,
      uid: metadata.uid ?? '',
      resourceVersion: metadata.resourceVersion ?? '',
      contentHash,
      resourceKind,
      resourceName,
      workloadKey: workloadKeyOf(resourceKind, resourceName),
      resourceNamespace: labels[LABEL_NAMESPACE] ?? namespace,
      containerName: labels[LABEL_CONTAINER] ?? '',
      image: {
        registry: report.registry?.server?.trim() ?? '',
        repository: report.artifact.repository.trim(),
        tag: report.artifact.tag?.trim() ?? '',
        digest: report.artifact.digest?.trim() ?? '',
      },
      osFamily: clip(report.os?.family, 128),
      osName: clip(report.os?.name, 128),
      osEosl: report.os?.eosl ?? null,
      scannerName: clip(report.scanner?.name, 128) ?? 'Trivy',
      scannerVersion: clip(report.scanner?.version, 128) ?? '',
      counts,
      fixableCount,
      reportUpdatedAt: new Date(report.updateTimestamp),
      findings,
      catalog: [...catalog.values()],
      unknownSeverities,
      duplicateFindings,
    },
  };
}
