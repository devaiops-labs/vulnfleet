import {
  accentOf,
  bars,
  callout,
  chapter,
  composition,
  coverPage,
  formatDate,
  metaLines,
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
import { SEVERITY_LABEL, type FindingsReportContent } from './findings-report-template.js';

/**
 * The vulnerability report of one namespace as a PDF (docs/adr/0022): the content of the
 * emailed report (docs/adr/0019) as a professional document about the project, the
 * namespace. A cover with the Branding logo and the document facts; 1. Executive summary
 * (totals, findings by severity, most affected images and packages); 2. Most severe
 * findings; 3. About this report. No product name, no cluster name, no links. Landscape A4,
 * with bookmarks and the logo on every page.
 */
export function renderFindingsReportPdf(
  content: FindingsReportContent,
  logo: PdfLogo | null = null,
): Promise<Buffer> {
  const project = content.namespace;
  const title = 'Vulnerability report';
  const t = content.totals;
  const brand: PdfBrand = {
    tagline: content.tagline,
    accent: accentOf(content.accentColor),
    logo,
  };
  return renderPdf(
    {
      title,
      productName: content.productName,
      author: content.sender,
      landscape: true,
      running: { brand, subject: project, cover: true },
    },
    (doc) => {
      coverPage(doc, brand, {
        kicker: 'VULNERABILITY REPORT',
        title: project,
        subtitle: 'Vulnerabilities found by the Trivy Operator in the images of this project',
        facts: [
          ['Project', project],
          ['Findings', n(t.occurrences)],
          ['Unique', `${n(t.unique)} vulnerabilities`],
          ['With a fix', `${n(t.fixable)} findings`],
          ['Filters', content.filters.join('; ') || 'None'],
          ['Source', 'Trivy Operator vulnerability reports'],
          ['Generated', formatDate(content.generatedAt)],
          ['Prepared by', content.sender],
        ],
        note: 'Generated from the vulnerability reports of the Trivy Operator. It reflects the findings at the time of generation.',
      });

      chapter(doc, '1. Executive summary', `${project}: exposure of the project`);
      const items: Tile[] = [
        { value: t.occurrences, label: 'Findings' },
        { value: t.unique, label: 'Unique vulnerabilities' },
        ...content.severities.map((severity) => ({
          value: t.bySeverity[severity],
          label: SEVERITY_LABEL[severity],
          mark: SEVERITY_COLOR[severity],
        })),
        { value: t.fixable, label: 'With a fix available' },
      ];
      tiles(doc, items, Math.min(items.length, 6));
      if (t.occurrences === 0) {
        callout(doc, 'No findings match these filters.');
        return;
      }
      section(doc, 'Findings by severity', 'Share of the findings');
      composition(
        doc,
        content.severities
          .filter((severity) => t.bySeverity[severity] > 0)
          .map((severity) => ({
            label: SEVERITY_LABEL[severity],
            value: t.bySeverity[severity],
            color: SEVERITY_COLOR[severity],
          })),
      );
      if (content.topImages.length > 0) {
        section(doc, 'Most affected images', 'Findings per image');
        bars(
          doc,
          content.topImages.map((entry) => ({ label: entry.label, value: entry.findings })),
          { labelWidth: 330, color: brand.accent },
        );
      }
      if (content.topPackages.length > 0) {
        section(doc, 'Most affected packages', 'Findings per package');
        bars(
          doc,
          content.topPackages.map((entry) => ({ label: entry.label, value: entry.findings })),
          { labelWidth: 330, color: brand.accent },
        );
      }

      chapter(
        doc,
        '2. Most severe findings',
        content.top.length < t.occurrences
          ? `The ${n(content.top.length)} most severe of ${n(t.occurrences)} findings, by severity and score`
          : `All ${n(t.occurrences)} findings, by severity and score`,
      );
      table(
        doc,
        [
          {
            header: 'Severity',
            weight: 11,
            cell: (f) => ({
              text: SEVERITY_LABEL[f.severity],
              bold: true,
              mark: SEVERITY_COLOR[f.severity],
              ...(f.score === null ? {} : { sub: `Score ${f.score.toFixed(1)}` }),
            }),
          },
          {
            header: 'Vulnerability',
            weight: 24,
            cell: (f) => ({
              text: f.vulnerabilityId,
              bold: true,
              ...(f.title ? { sub: f.title } : {}),
            }),
          },
          {
            header: 'Package',
            weight: 22,
            cell: (f) => ({
              text: f.packageEcosystem ? `${f.packageName} (${f.packageEcosystem})` : f.packageName,
              sub: `${f.installedVersion || '-'} ${f.fixedVersion ? `-> ${f.fixedVersion}` : '(no fix yet)'}`,
            }),
          },
          {
            header: 'Workload',
            weight: 19,
            cell: (f) => ({
              text: f.resourceName,
              sub: f.containerName ? `${f.resourceKind} - ${f.containerName}` : f.resourceKind,
            }),
          },
          { header: 'Image', weight: 24, cell: (f) => ({ text: f.image, mono: true }) },
        ],
        content.top,
      );

      chapter(doc, '3. About this report');
      metaLines(doc, [
        [
          'Scope',
          `The findings of ${project} that match the filters, within what ${content.sender} can see.`,
        ],
        [
          'Findings',
          'One finding is one vulnerability in one package of one container image of a workload. Unique vulnerabilities count each identifier once.',
        ],
        [
          'Severities',
          `${content.severities.map((severity) => SEVERITY_LABEL[severity]).join(', ')}, as set for the portal.`,
        ],
        ['With a fix', 'Findings whose package has a fixed version available.'],
        [
          'Order',
          'Most severe first, then the highest score. The full list can be exported to CSV.',
        ],
      ]);
    },
  );
}
