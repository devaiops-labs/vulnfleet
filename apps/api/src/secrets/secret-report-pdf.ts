import type { SecretFindingDto, SecretImageDto, Severity } from '@vulnfleet/shared';
import {
  accentOf,
  bars,
  callout,
  chapter,
  composition,
  coverPage,
  formatDate,
  metaLines,
  MUTED,
  n,
  renderPdf,
  section,
  SEVERITY_COLOR,
  table,
  tiles,
  type PdfBrand,
  type PdfLogo,
  type Tile,
} from '../common/pdf.js';

export interface SecretReportImage {
  image: SecretImageDto;
  /** "Deployment payments-api (api)", one per visible report. */
  workloads: string[];
  /** Every exposed secret of the image in the namespace, most severe first (masked). */
  secrets: SecretFindingDto[];
}

export interface SecretReportContent {
  productName: string;
  tagline: string;
  accentColor: string | null;
  /** The logo configured in Branding (PNG or JPEG), else the built-in mark. */
  logo: PdfLogo | null;
  /** The project the report is about. */
  namespace: string;
  generatedAt: Date;
  author: string;
  /** Workloads (current reports) of the namespace scanned for secrets. */
  scannedWorkloads: number;
  /** Every scanned image of the namespace, with or without secrets. */
  images: SecretReportImage[];
}

const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  UNKNOWN: 'Unknown',
};
const SEVERITY_ORDER: readonly Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];

export interface SecretReportSummary {
  secrets: number;
  bySeverity: Record<Severity, number>;
  rules: { ruleId: string; title: string; severity: Severity; secrets: number }[];
  categories: { category: string; secrets: number }[];
  exposedImages: number;
  exposedWorkloads: number;
}

/** Totals and breakdowns of the whole namespace, from the secrets themselves. */
export function summarize(images: readonly SecretReportImage[]): SecretReportSummary {
  const bySeverity: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };
  const rules = new Map<
    string,
    { ruleId: string; title: string; severity: Severity; secrets: number }
  >();
  const categories = new Map<string, number>();
  const workloads = new Set<string>();
  let secrets = 0;
  for (const entry of images) {
    for (const secret of entry.secrets) {
      secrets += 1;
      bySeverity[secret.severity] += 1;
      workloads.add(`${secret.resourceKind}/${secret.resourceName}/${secret.containerName}`);
      categories.set(secret.category, (categories.get(secret.category) ?? 0) + 1);
      const rule = rules.get(secret.ruleId) ?? {
        ruleId: secret.ruleId,
        title: secret.title,
        severity: secret.severity,
        secrets: 0,
      };
      rule.secrets += 1;
      if (SEVERITY_ORDER.indexOf(secret.severity) < SEVERITY_ORDER.indexOf(rule.severity)) {
        rule.severity = secret.severity;
      }
      rules.set(secret.ruleId, rule);
    }
  }
  return {
    secrets,
    bySeverity,
    rules: [...rules.values()].sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
        b.secrets - a.secrets ||
        a.ruleId.localeCompare(b.ruleId),
    ),
    categories: [...categories]
      .map(([category, count]) => ({ category, secrets: count }))
      .sort((a, b) => b.secrets - a.secrets || a.category.localeCompare(b.category)),
    exposedImages: images.filter((entry) => entry.secrets.length > 0).length,
    exposedWorkloads: workloads.size,
  };
}

/**
 * The exposed secrets of one namespace as a PDF (docs/adr/0022, docs/adr/0023). The namespace
 * is the project: a cover with the logo configured in Branding and the document facts;
 * 1. Executive summary (totals, severities, categories, rules); 2. Images and workloads;
 * 3. Exposed secrets (every one, masked); 4. About this report. No product name, no cluster
 * name, no links, and never a secret value. Landscape A4, with bookmarks and the logo on
 * every page after the cover.
 */
export function renderSecretReportPdf(content: SecretReportContent): Promise<Buffer> {
  const summary = summarize(content.images);
  const project = content.namespace;
  const title = 'Exposed secrets report';
  const brand: PdfBrand = {
    tagline: content.tagline,
    accent: accentOf(content.accentColor),
    logo: content.logo,
  };
  const severities = SEVERITY_ORDER.filter(
    (severity) => severity !== 'UNKNOWN' || summary.bySeverity.UNKNOWN > 0,
  );
  return renderPdf(
    {
      title,
      productName: content.productName,
      author: content.author,
      landscape: true,
      running: { brand, subject: project, cover: true },
    },
    (doc) => {
      coverPage(doc, brand, {
        kicker: 'EXPOSED SECRETS REPORT',
        title: project,
        subtitle: 'Secrets found by the Trivy Operator in the files of the images of this project',
        facts: [
          ['Project', project],
          ['Exposed secrets', n(summary.secrets)],
          ['Critical / High', `${n(summary.bySeverity.CRITICAL)} / ${n(summary.bySeverity.HIGH)}`],
          ['Rules matched', n(summary.rules.length)],
          ['Images', `${n(summary.exposedImages)} of ${n(content.images.length)} scanned`],
          ['Workloads', `${n(summary.exposedWorkloads)} of ${n(content.scannedWorkloads)} scanned`],
          ['Source', 'Trivy Operator exposed secret reports'],
          ['Generated', formatDate(content.generatedAt)],
          ['Prepared by', content.author],
        ],
        note: 'Secret values are never included: every matching line is masked. It reflects the reports at the time of generation.',
      });

      chapter(doc, '1. Executive summary', `${project}: secrets exposed in the images`);
      const items: Tile[] = [
        { value: summary.secrets, label: 'Exposed secrets' },
        ...severities.map((severity) => ({
          value: summary.bySeverity[severity],
          label: SEVERITY_LABEL[severity],
          mark: SEVERITY_COLOR[severity],
        })),
        { value: summary.rules.length, label: 'Rules matched' },
        { value: summary.exposedImages, label: 'Images with secrets' },
        { value: summary.exposedWorkloads, label: 'Workloads with secrets' },
      ];
      tiles(doc, items, 4);
      if (summary.secrets === 0) {
        callout(
          doc,
          content.images.length === 0
            ? 'No exposed secret reports in this namespace yet.'
            : 'No exposed secrets were found in the images of this namespace.',
        );
        return;
      }
      section(doc, 'Exposed secrets by severity', 'Share of the secrets');
      composition(
        doc,
        severities
          .filter((severity) => summary.bySeverity[severity] > 0)
          .map((severity) => ({
            label: SEVERITY_LABEL[severity],
            value: summary.bySeverity[severity],
            color: SEVERITY_COLOR[severity],
          })),
      );
      section(doc, 'By category', 'Secrets per rule category');
      bars(
        doc,
        summary.categories.slice(0, 10).map((entry) => ({
          label: entry.category,
          value: entry.secrets,
        })),
        { labelWidth: 220, color: brand.accent },
      );
      section(doc, 'Rules matched', 'Most severe first');
      table(
        doc,
        [
          {
            header: 'Severity',
            weight: 12,
            cell: (rule) => ({
              text: SEVERITY_LABEL[rule.severity],
              bold: true,
              mark: SEVERITY_COLOR[rule.severity],
            }),
          },
          { header: 'Rule', weight: 26, cell: (rule) => ({ text: rule.ruleId, mono: true }) },
          { header: 'Title', weight: 50, cell: (rule) => ({ text: rule.title }) },
          {
            header: 'Secrets',
            weight: 12,
            align: 'right',
            cell: (rule) => ({ text: n(rule.secrets) }),
          },
        ],
        summary.rules,
      );

      chapter(
        doc,
        '2. Images and workloads',
        `${n(summary.exposedImages)} of ${n(content.images.length)} scanned images with exposed secrets`,
      );
      table(
        doc,
        [
          {
            header: 'Image',
            weight: 38,
            cell: (entry) => ({
              text: entry.image.reference,
              mono: true,
              ...(entry.image.digest ? { sub: entry.image.digest } : {}),
            }),
          },
          {
            header: 'Secrets',
            weight: 9,
            align: 'right',
            cell: (entry) =>
              entry.secrets.length > 0
                ? { text: n(entry.secrets.length), bold: true }
                : { text: '0', color: MUTED },
          },
          {
            header: 'By severity',
            weight: 18,
            cell: (entry) => ({
              text:
                entry.secrets.length > 0
                  ? severities
                      .filter((severity) => entry.image.bySeverity[severity] > 0)
                      .map(
                        (severity) =>
                          `${SEVERITY_LABEL[severity]} ${n(entry.image.bySeverity[severity])}`,
                      )
                      .join(', ')
                  : 'None found',
              ...(entry.secrets.length > 0 ? {} : { color: MUTED }),
            }),
          },
          {
            header: 'Workloads',
            weight: 35,
            cell: (entry) => ({ text: entry.workloads.join(', ') || '-' }),
          },
        ],
        content.images,
      );

      chapter(doc, '3. Exposed secrets', 'Every secret found, by image; values are masked');
      const exposed = content.images.filter((entry) => entry.secrets.length > 0);
      exposed.forEach((entry, index) => {
        // The first image starts under the chapter title; each other one on a new page.
        if (index > 0) {
          doc.addPage();
          doc.y = doc.page.margins.top;
        }
        const label = `3.${String(index + 1)} ${entry.image.reference}`;
        doc.outline.addItem(label);
        section(doc, label, `Image ${String(index + 1)} of ${String(exposed.length)}`, 0);
        metaLines(doc, [
          ['Image', entry.image.reference],
          ['Digest', entry.image.digest || '-'],
          ['Secrets', n(entry.secrets.length)],
          ['Scanner', entry.image.scanner ?? '-'],
          ['Scanned', formatDate(new Date(entry.image.scannedAt))],
          ['Workloads', entry.workloads.join(', ') || '-'],
        ]);
        table(
          doc,
          [
            {
              header: 'Severity',
              weight: 10,
              cell: (s) => ({
                text: SEVERITY_LABEL[s.severity],
                bold: true,
                mark: SEVERITY_COLOR[s.severity],
              }),
            },
            {
              header: 'Rule',
              weight: 22,
              cell: (s) => ({ text: s.title, bold: true, sub: `${s.ruleId} - ${s.category}` }),
            },
            { header: 'File', weight: 24, cell: (s) => ({ text: s.target || '-', mono: true }) },
            {
              header: 'Match (masked)',
              weight: 28,
              cell: (s) => ({ text: s.match, mono: true }),
            },
            {
              header: 'Workload',
              weight: 16,
              cell: (s) => ({
                text: s.resourceName,
                sub: s.containerName ? `${s.resourceKind} - ${s.containerName}` : s.resourceKind,
              }),
            },
          ],
          entry.secrets,
          { compact: true },
        );
      });

      chapter(doc, '4. About this report');
      metaLines(doc, [
        [
          'Scope',
          `The exposed secrets of ${project}, within what ${content.author} can see: the newest report of each workload and container, outside excluded namespaces.`,
        ],
        [
          'Exposed secret',
          'One rule of the Trivy secret scanner that matched in one file of one container image of a workload: a password, key, or token stored in plain text.',
        ],
        [
          'Masking',
          'The value of a secret is never stored or printed. The matching line keeps the mask of the Trivy Operator, and any remaining key material is masked again.',
        ],
        [
          'Severities',
          'Every severity reported by the Trivy Operator: Critical, High, Medium, Low.',
        ],
        [
          'What to do',
          'Treat every exposed secret as compromised: revoke or rotate it, remove it from the image (use a Secret or a secret manager at run time), rebuild, and redeploy.',
        ],
      ]);
    },
  );
}
