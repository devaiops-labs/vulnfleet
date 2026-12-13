import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { TrivyResource } from '../k8s/cluster-client.js';
import { clip, purl, workloadKeyOf, type ReportKey } from './trivy-report.js';

/**
 * Zod schemas for SbomReport and ClusterSbomReport (aquasecurity.github.io/v1alpha1,
 * docs/adr/0021). report.components holds a CycloneDX BOM. Unknown fields are tolerated
 * and optional fields may be missing or null, so newer operator versions keep working.
 */
const optionalText = z.string().nullish();

const licenseChoiceSchema = z.looseObject({
  license: z.looseObject({ id: optionalText, name: optionalText, url: optionalText }).nullish(),
  expression: optionalText,
});

export const cycloneDxComponentSchema = z.looseObject({
  'bom-ref': optionalText,
  type: optionalText,
  name: z.string().nullish(),
  group: optionalText,
  version: optionalText,
  purl: optionalText,
  licenses: z.array(licenseChoiceSchema).nullish(),
});

export const cycloneDxBomSchema = z.looseObject({
  bomFormat: optionalText,
  specVersion: z.union([z.string(), z.number()]).nullish(),
  serialNumber: optionalText,
  metadata: z.looseObject({ component: cycloneDxComponentSchema.nullish() }).nullish(),
  components: z.array(cycloneDxComponentSchema).nullish(),
  dependencies: z.array(z.looseObject({ ref: optionalText })).nullish(),
});

export const sbomReportSchema = z.looseObject({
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
    scanner: z
      .looseObject({ name: optionalText, vendor: optionalText, version: optionalText })
      .nullish(),
    summary: z
      .looseObject({
        componentsCount: z.number().int().min(0).nullish(),
        dependenciesCount: z.number().int().min(0).nullish(),
      })
      .nullish(),
    updateTimestamp: z.string().refine((value) => !Number.isNaN(Date.parse(value)), {
      error: 'Invalid timestamp',
    }),
    components: cycloneDxBomSchema,
  }),
});

/** Components kept per SBOM; the rest are dropped (and counted) to bound memory and rows. */
export const MAX_SBOM_COMPONENTS = 50_000;
const MAX_LICENSES = 16;

export interface NormalizedComponent {
  bomRef: string | null;
  type: string;
  name: string;
  group: string | null;
  version: string;
  purl: string | null;
  /** purl type in lower case (npm, maven, deb...), '' without a purl. */
  ecosystem: string;
  licenses: string[];
}

export interface NormalizedSbomReport {
  scope: 'NAMESPACED' | 'CLUSTER';
  /** '' for cluster-scoped reports. */
  namespace: string;
  name: string;
  uid: string;
  resourceVersion: string;
  contentHash: string;
  resourceKind: string;
  resourceName: string;
  workloadKey: string;
  resourceNamespace: string;
  containerName: string;
  image: { registry: string; repository: string; tag: string; digest: string };
  /** Identity of the image SBOM shared by every report of the image: see imageKeyOf(). */
  imageKey: string;
  /**
   * Hash of the BOM content (components, dependencies, spec version), without the serial
   * number and timestamp of each scan: equal for every report of the same image content.
   */
  bomHash: string;
  /** The CycloneDX document as reported. */
  bomJson: string;
  specVersion: string | null;
  serialNumber: string | null;
  osFamily: string | null;
  osName: string | null;
  scannerName: string;
  scannerVersion: string;
  components: NormalizedComponent[];
  dependencyCount: number;
  /** Components without a name, or beyond MAX_SBOM_COMPONENTS, left out. */
  droppedComponents: number;
  reportUpdatedAt: Date;
}

export type SbomParseResult =
  | { ok: true; report: NormalizedSbomReport }
  | { ok: false; key: ReportKey | undefined; issues: string[] };

const LABEL_KIND = 'trivy-operator.resource.kind';
const LABEL_NAME = 'trivy-operator.resource.name';
const LABEL_NAMESPACE = 'trivy-operator.resource.namespace';
const LABEL_CONTAINER = 'trivy-operator.container.name';

/**
 * The SBOM of an image is stored once (docs/adr/0021): by the digest, which identifies the
 * content, or by the full reference when the report has none.
 */
export function imageKeyOf(image: {
  registry: string;
  repository: string;
  tag: string;
  digest: string;
}): string {
  if (image.digest !== '') return image.digest;
  return `ref:${image.registry}/${image.repository}:${image.tag}`;
}

/** License ids, names, or expressions of a component, de-duplicated, in order. */
export function licensesOf(choices: z.infer<typeof licenseChoiceSchema>[] | null | undefined) {
  const licenses: string[] = [];
  for (const choice of choices ?? []) {
    const value =
      clip(choice.license?.id, 256) ??
      clip(choice.license?.name, 256) ??
      clip(choice.expression, 512);
    if (value !== null && !licenses.includes(value)) licenses.push(value);
    if (licenses.length >= MAX_LICENSES) break;
  }
  return licenses;
}

function normalizeComponent(
  component: z.infer<typeof cycloneDxComponentSchema>,
): NormalizedComponent | null {
  const name = clip(component.name, 1_024);
  if (name === null) return null;
  const packageUrl = purl(component.purl);
  return {
    bomRef: clip(component['bom-ref'], 2_048),
    type: (clip(component.type, 64) ?? 'library').toLowerCase(),
    name,
    group: clip(component.group, 1_024),
    version: clip(component.version, 1_024) ?? '',
    purl: packageUrl,
    ecosystem: packageUrl ? (/^pkg:([^/]+)\//i.exec(packageUrl)?.[1] ?? '').toLowerCase() : '',
    licenses: licensesOf(component.licenses),
  };
}

function extractKey(item: unknown, clusterScoped: boolean): ReportKey | undefined {
  if (!item || typeof item !== 'object') return undefined;
  const metadata = (item as { metadata?: unknown }).metadata;
  if (!metadata || typeof metadata !== 'object') return undefined;
  const { name, namespace } = metadata as { name?: unknown; namespace?: unknown };
  if (typeof name !== 'string' || name.length === 0) return undefined;
  if (clusterScoped) return { namespace: '', name };
  return typeof namespace === 'string' && namespace.length > 0 ? { namespace, name } : undefined;
}

export function parseSbomReport(
  item: unknown,
  resource: Extract<TrivyResource, 'sbomreports' | 'clustersbomreports'>,
): SbomParseResult {
  const clusterScoped = resource === 'clustersbomreports';
  const parsed = sbomReportSchema.safeParse(item);
  if (!parsed.success) {
    return {
      ok: false,
      key: extractKey(item, clusterScoped),
      issues: parsed.error.issues
        .slice(0, 5)
        .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`),
    };
  }
  const { metadata, report } = parsed.data;
  const namespace = clusterScoped ? '' : (metadata.namespace ?? '');
  if (!clusterScoped && namespace === '') {
    return { ok: false, key: undefined, issues: ['metadata.namespace: Required for SbomReport'] };
  }
  const labels = metadata.labels ?? {};
  const owner = metadata.ownerReferences?.[0];
  const bom = report.components;

  const components: NormalizedComponent[] = [];
  const seen = new Set<string>();
  let dropped = 0;
  let osFamily: string | null = null;
  let osName: string | null = null;
  for (const raw of bom.components ?? []) {
    const component = normalizeComponent(raw);
    if (component === null || components.length >= MAX_SBOM_COMPONENTS) {
      dropped += 1;
      continue;
    }
    // The same entry listed twice is one component.
    const identity = JSON.stringify([
      component.bomRef,
      component.type,
      component.group,
      component.name,
      component.version,
      component.purl,
    ]);
    if (seen.has(identity)) continue;
    seen.add(identity);
    if (component.type === 'operating-system' && osFamily === null) {
      osFamily = clip(component.name, 128);
      osName = clip(component.version, 128);
    }
    components.push(component);
  }

  const image = {
    registry: report.registry?.server?.trim() ?? '',
    repository: report.artifact.repository.trim(),
    tag: report.artifact.tag?.trim() ?? '',
    digest: report.artifact.digest?.trim() ?? '',
  };
  const bomJson = JSON.stringify(bom);
  const resourceKind = labels[LABEL_KIND] ?? owner?.kind ?? 'Unknown';
  const resourceName = labels[LABEL_NAME] ?? owner?.name ?? metadata.name;
  const specVersion =
    bom.specVersion === null || bom.specVersion === undefined ? null : String(bom.specVersion);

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
      workloadKey: workloadKeyOf(resourceKind, resourceName),
      resourceNamespace: labels[LABEL_NAMESPACE] ?? namespace,
      containerName: labels[LABEL_CONTAINER] ?? '',
      image,
      imageKey: imageKeyOf(image),
      bomHash: createHash('sha256')
        .update(
          JSON.stringify([
            bom.specVersion ?? null,
            bom.metadata?.component ?? null,
            bom.components ?? [],
            bom.dependencies ?? [],
          ]),
        )
        .digest('hex'),
      bomJson,
      specVersion: clip(specVersion, 16),
      serialNumber: clip(bom.serialNumber, 256),
      osFamily,
      osName,
      scannerName: clip(report.scanner?.name, 128) ?? 'Trivy',
      scannerVersion: clip(report.scanner?.version, 128) ?? '',
      components,
      dependencyCount: report.summary?.dependenciesCount ?? bom.dependencies?.length ?? 0,
      droppedComponents: dropped,
      reportUpdatedAt: new Date(report.updateTimestamp),
    },
  };
}
