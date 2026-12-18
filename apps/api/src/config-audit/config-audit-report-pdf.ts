import type { ConfigAuditFindingDto, ConfigAuditResourceDto, Severity } from '@vulnfleet/shared';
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

export interface ConfigAuditReportResource {
  resource: ConfigAuditResourceDto;
  /** Every failed check of the resource, most severe first. */
  checks: ConfigAuditFindingDto[];
}

export interface ConfigAuditReportContent {
  productName: string;
  tagline: string;
  accentColor: string | null;
  /** The logo configured in Branding (PNG or JPEG), else the built-in mark. */
  logo: PdfLogo | null;
  /** The project the report is about. */
  namespace: string;
  generatedAt: Date;
  author: string;
  /** Every audited resource of the namespace, with or without failed checks. */
  resources: ConfigAuditReportResource[];
}

const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  UNKNOWN: 'Unknown',
};
const SEVERITY_ORDER: readonly Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];

export interface ConfigAuditReportSummary {
  failedChecks: number;
  bySeverity: Record<Severity, number>;
  checks: { checkId: string; title: string; severity: Severity; resources: number }[];
  kinds: { kind: string; failedChecks: number }[];
  failingResources: number;
}

/** Totals and breakdowns of the whole namespace, from the failed checks themselves. */
export function summarize(
  resources: readonly ConfigAuditReportResource[],
): ConfigAuditReportSummary {
  const bySeverity: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    UNKNOWN: 0,
  };
  const checks = new Map<
    string,
    { checkId: string; title: string; severity: Severity; resources: Set<string> }
  >();
  const kinds = new Map<string, number>();
  let failedChecks = 0;
  for (const entry of resources) {
    for (const check of entry.checks) {
      failedChecks += 1;
      bySeverity[check.severity] += 1;
      kinds.set(check.resourceKind, (kinds.get(check.resourceKind) ?? 0) + 1);
      const summary = checks.get(check.checkId) ?? {
        checkId: check.checkId,
        title: check.title,
        severity: check.severity,
        resources: new Set<string>(),
      };
      summary.resources.add(check.resourceId);
      if (SEVERITY_ORDER.indexOf(check.severity) < SEVERITY_ORDER.indexOf(summary.severity)) {
        summary.severity = check.severity;
      }
      checks.set(check.checkId, summary);
    }
  }
  return {
    failedChecks,
    bySeverity,
    checks: [...checks.values()]
      .map((check) => ({ ...check, resources: check.resources.size }))
      .sort(
        (a, b) =>
          SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
          b.resources - a.resources ||
          a.checkId.localeCompare(b.checkId),
      ),
    kinds: [...kinds]
      .map(([kind, count]) => ({ kind, failedChecks: count }))
      .sort((a, b) => b.failedChecks - a.failedChecks || a.kind.localeCompare(b.kind)),
    failingResources: resources.filter((entry) => entry.checks.length > 0).length,
  };
}

const resourceLabel = (resource: ConfigAuditResourceDto) =>
  `${resource.resourceKind} ${resource.resourceName}`;

/**
 * The config audit of one namespace as a PDF (docs/adr/0022, docs/adr/0024). The namespace
 * is the project: a cover with the logo configured in Branding and the document facts;
 * 1. Executive summary (totals, severities, kinds, checks); 2. Resources; 3. Failed checks
 * (every one, by resource, with the remediation); 4. About this report. No product name, no
 * cluster name, no links. Landscape A4, with bookmarks and the logo on every page after the
 * cover.
 */
export function renderConfigAuditReportPdf(content: ConfigAuditReportContent): Promise<Buffer> {
  const summary = summarize(content.resources);
  const project = content.namespace;
  const title = 'Config audit report';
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
        kicker: 'CONFIG AUDIT REPORT',
        title: project,
        subtitle: 'Configuration checks of the Kubernetes resources of this project',
        facts: [
          ['Project', project],
          ['Failed checks', n(summary.failedChecks)],
          ['Critical / High', `${n(summary.bySeverity.CRITICAL)} / ${n(summary.bySeverity.HIGH)}`],
          ['Distinct checks', n(summary.checks.length)],
          [
            'Resources',
            `${n(summary.failingResources)} of ${n(content.resources.length)} audited with failed checks`,
          ],
          ['Source', 'Trivy Operator config audit reports'],
          ['Generated', formatDate(content.generatedAt)],
          ['Prepared by', content.author],
        ],
        note: 'It reflects the reports at the time of generation.',
      });

      chapter(doc, '1. Executive summary', `${project}: misconfigured resources`);
      const items: Tile[] = [
        { value: summary.failedChecks, label: 'Failed checks' },
        ...severities.map((severity) => ({
          value: summary.bySeverity[severity],
          label: SEVERITY_LABEL[severity],
          mark: SEVERITY_COLOR[severity],
        })),
        { value: summary.checks.length, label: 'Distinct checks' },
        { value: summary.failingResources, label: 'Resources with failures' },
        { value: content.resources.length, label: 'Resources audited' },
      ];
      tiles(doc, items, 4);
      if (summary.failedChecks === 0) {
        callout(
          doc,
          content.resources.length === 0
            ? 'No config audit reports in this namespace yet.'
            : 'Every audited resource of this namespace passed its checks.',
        );
        return;
      }
      section(doc, 'Failed checks by severity', 'Share of the failed checks');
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
      section(doc, 'By resource kind', 'Failed checks per kind of resource');
      bars(
        doc,
        summary.kinds.slice(0, 10).map((entry) => ({
          label: entry.kind,
          value: entry.failedChecks,
        })),
        { labelWidth: 220, color: brand.accent },
      );
      section(doc, 'Checks that failed', 'Most severe first');
      table(
        doc,
        [
          {
            header: 'Severity',
            weight: 12,
            cell: (check) => ({
              text: SEVERITY_LABEL[check.severity],
              bold: true,
              mark: SEVERITY_COLOR[check.severity],
            }),
          },
          { header: 'Check', weight: 14, cell: (check) => ({ text: check.checkId, mono: true }) },
          { header: 'Title', weight: 60, cell: (check) => ({ text: check.title }) },
          {
            header: 'Resources',
            weight: 14,
            align: 'right',
            cell: (check) => ({ text: n(check.resources) }),
          },
        ],
        summary.checks,
      );

      chapter(
        doc,
        '2. Resources',
        `${n(summary.failingResources)} of ${n(content.resources.length)} audited resources with failed checks`,
      );
      table(
        doc,
        [
          {
            header: 'Resource',
            weight: 44,
            cell: (entry) => ({
              text: entry.resource.resourceName,
              mono: true,
              sub: entry.resource.resourceKind,
            }),
          },
          {
            header: 'Failed',
            weight: 10,
            align: 'right',
            cell: (entry) =>
              entry.checks.length > 0
                ? { text: n(entry.checks.length), bold: true }
                : { text: '0', color: MUTED },
          },
          {
            header: 'By severity',
            weight: 30,
            cell: (entry) => ({
              text:
                entry.checks.length > 0
                  ? severities
                      .filter((severity) => entry.resource.bySeverity[severity] > 0)
                      .map(
                        (severity) =>
                          `${SEVERITY_LABEL[severity]} ${n(entry.resource.bySeverity[severity])}`,
                      )
                      .join(', ')
                  : 'All checks passed',
              ...(entry.checks.length > 0 ? {} : { color: MUTED }),
            }),
          },
          {
            header: 'Audited',
            weight: 16,
            cell: (entry) => ({ text: formatDate(new Date(entry.resource.scannedAt)) }),
          },
        ],
        content.resources,
      );

      chapter(doc, '3. Failed checks', 'Every failed check, by resource, with its remediation');
      const failing = content.resources.filter((entry) => entry.checks.length > 0);
      failing.forEach((entry, index) => {
        // The first resource starts under the chapter title; each other one on a new page.
        if (index > 0) {
          doc.addPage();
          doc.y = doc.page.margins.top;
        }
        const label = `3.${String(index + 1)} ${resourceLabel(entry.resource)}`;
        doc.outline.addItem(label);
        section(doc, label, `Resource ${String(index + 1)} of ${String(failing.length)}`, 0);
        metaLines(doc, [
          ['Resource', resourceLabel(entry.resource)],
          ['Failed checks', n(entry.checks.length)],
          ['Scanner', entry.resource.scanner ?? '-'],
          ['Audited', formatDate(new Date(entry.resource.scannedAt))],
        ]);
        table(
          doc,
          [
            {
              header: 'Severity',
              weight: 10,
              cell: (c) => ({
                text: SEVERITY_LABEL[c.severity],
                bold: true,
                mark: SEVERITY_COLOR[c.severity],
              }),
            },
            {
              header: 'Check',
              weight: 26,
              cell: (c) => ({ text: c.title, bold: true, sub: `${c.checkId} - ${c.category}` }),
            },
            { header: 'Finding', weight: 34, cell: (c) => ({ text: c.messages || c.description }) },
            { header: 'Remediation', weight: 30, cell: (c) => ({ text: c.remediation || '-' }) },
          ],
          entry.checks,
          { compact: true },
        );
      });

      chapter(doc, '4. About this report');
      metaLines(doc, [
        [
          'Scope',
          `The config audit of ${project}, within what ${content.author} can see: the newest report of each resource, outside excluded namespaces. Cluster-scoped resources are not part of a namespace report.`,
        ],
        [
          'Failed check',
          'One configuration check of the Trivy Operator (for example KSV001) that failed on one Kubernetes resource of this namespace: a workload, a Role, a Service, a ConfigMap.',
        ],
        [
          'Severities',
          'Every severity reported by the Trivy Operator: Critical, High, Medium, Low.',
        ],
        [
          'What to do',
          'Fix the resource in its source (manifest, Helm chart, or Kustomize overlay) as the remediation says, and redeploy; the Trivy Operator audits it again.',
        ],
      ]);
    },
  );
}
