import {
  SBOM_TYPE_ORDER,
  type SbomComponentDto,
  type SbomImageDto,
  type SbomOverview,
} from '@vulnfleet/shared';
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
  OTHER,
  renderPdf,
  section,
  SERIES,
  table,
  tiles,
  type Bar,
  type PdfBrand,
  type PdfLogo,
} from '../common/pdf.js';

export interface SbomReportImage {
  image: SbomImageDto;
  /** "Deployment payments-api (api)", one per visible report. */
  workloads: string[];
  /** Every component of the image, in name order. */
  components: SbomComponentDto[];
}

export interface SbomReportContent {
  productName: string;
  tagline: string;
  accentColor: string | null;
  /** The logo configured in Branding (PNG or JPEG), else the built-in mark. */
  logo: PdfLogo | null;
  /** The software the report is about. '' = cluster-scoped reports. */
  namespace: string;
  generatedAt: Date;
  author: string;
  images: SbomReportImage[];
}

export interface SbomReportSummary {
  images: number;
  workloads: number;
  components: number;
  uniqueComponents: number;
  vulnerableComponents: number;
  withoutLicense: number;
  /** Images with at least one component without a license. */
  withoutLicenseImages: number;
  byType: SbomOverview['byType'];
  byEcosystem: SbomOverview['byEcosystem'];
  /** Every license, most frequent first, with the images that ship it. */
  licenses: { license: string; components: number; images: number }[];
}

const descending =
  <T extends { components: number }>(key: (entry: T) => string) =>
  (a: T, b: T) =>
    b.components - a.components || key(a).localeCompare(key(b));

/** Totals and breakdowns of the whole namespace, from the components themselves. */
export function summarize(images: readonly SbomReportImage[]): SbomReportSummary {
  const byType = new Map<string, number>();
  const byEcosystem = new Map<string, number>();
  const licenses = new Map<string, { components: number; images: Set<string> }>();
  const unique = new Set<string>();
  let components = 0;
  let vulnerable = 0;
  let withoutLicense = 0;
  let workloads = 0;
  const unlicensedImages = new Set<string>();
  for (const { image, components: list, workloads: names } of images) {
    workloads += names.length;
    for (const component of list) {
      components += 1;
      unique.add(`${component.group ?? ''}/${component.name}@${component.version}`);
      if (component.vulnerabilities > 0) vulnerable += 1;
      byType.set(component.type, (byType.get(component.type) ?? 0) + 1);
      if (component.ecosystem) {
        byEcosystem.set(component.ecosystem, (byEcosystem.get(component.ecosystem) ?? 0) + 1);
      }
      if (component.licenses.length === 0) {
        withoutLicense += 1;
        unlicensedImages.add(image.id);
      }
      for (const license of component.licenses) {
        const entry = licenses.get(license) ?? { components: 0, images: new Set<string>() };
        entry.components += 1;
        entry.images.add(image.id);
        licenses.set(license, entry);
      }
    }
  }
  return {
    images: images.length,
    workloads,
    components,
    uniqueComponents: unique.size,
    vulnerableComponents: vulnerable,
    withoutLicense,
    withoutLicenseImages: unlicensedImages.size,
    byType: [...byType]
      .map(([type, count]) => ({ type, components: count }))
      .sort(descending((entry) => entry.type)),
    byEcosystem: [...byEcosystem]
      .map(([ecosystem, count]) => ({ ecosystem, components: count }))
      .sort(descending((entry) => entry.ecosystem)),
    licenses: [...licenses]
      .map(([license, entry]) => ({
        license,
        components: entry.components,
        images: entry.images.size,
      }))
      .sort(descending((entry) => entry.license)),
  };
}

/** Component types as parts of the whole, with their fixed colors; the rest as "Other". */
export function typeParts(byType: SbomOverview['byType']): Bar[] {
  const known: Bar[] = [];
  let rest = 0;
  for (const entry of byType) {
    const slot = (SBOM_TYPE_ORDER as readonly string[]).indexOf(entry.type);
    if (slot === -1) rest += entry.components;
    else known.push({ label: entry.type, value: entry.components, color: SERIES[slot] ?? OTHER });
  }
  return rest > 0 ? [...known, { label: 'Other', value: rest, color: OTHER }] : known;
}

const share = (part: number, whole: number) =>
  whole === 0 ? '-' : `${((part / whole) * 100).toFixed(1)}%`;

function componentName(component: SbomComponentDto): string {
  return component.group ? `${component.group}/${component.name}` : component.name;
}

/** The software the report describes: the namespace, or the cluster-scoped resources. */
export function softwareName(namespace: string): string {
  return namespace || 'Cluster-scoped resources';
}

/**
 * The software bill of materials of one namespace as a PDF (docs/adr/0022). The namespace is
 * the software: a cover with the logo configured in Branding and the document facts; then
 * the executive summary (totals, types, ecosystems), every license, the
 * images and the workloads that run them, and every component of every image. Landscape
 * A4, with bookmarks, and a running header with the logo on every page after the cover.
 */
export function renderSbomReportPdf(content: SbomReportContent): Promise<Buffer> {
  const summary = summarize(content.images);
  const software = softwareName(content.namespace);
  const title = 'Software bill of materials';
  const brand: PdfBrand = {
    tagline: content.tagline,
    accent: accentOf(content.accentColor),
    logo: content.logo,
  };
  return renderPdf(
    {
      title,
      productName: content.productName,
      author: content.author,
      landscape: true,
      running: { brand, subject: software, cover: true },
    },
    (doc) => {
      const specs = [
        ...new Set(content.images.map((entry) => entry.image.specVersion).filter(Boolean)),
      ];
      coverPage(doc, brand, {
        kicker: 'SOFTWARE BILL OF MATERIALS',
        title: software,
        subtitle: 'Software composition report: every image, component, and license',
        facts: [
          ['Software', software],
          ['Images', n(summary.images)],
          ['Workloads', n(summary.workloads)],
          ['Components', `${n(summary.components)} (${n(summary.uniqueComponents)} unique)`],
          ['Licenses', n(summary.licenses.length)],
          ['Format', `CycloneDX${specs.length > 0 ? ` ${specs.join(', ')}` : ''}`],
          ['Source', 'Trivy Operator SBOM reports'],
          ['Generated', formatDate(content.generatedAt)],
          ['Prepared by', content.author],
        ],
        note: 'Generated from the SBOM reports of the Trivy Operator. It reflects the inventory at the time of generation.',
      });

      chapter(doc, '1. Executive summary', `${software}: what the software is made of`);
      tiles(
        doc,
        [
          { value: summary.images, label: 'Images' },
          { value: summary.workloads, label: 'Workloads' },
          { value: summary.components, label: 'Components' },
          { value: summary.uniqueComponents, label: 'Unique components' },
          { value: summary.licenses.length, label: 'Licenses' },
          {
            value: share(summary.components - summary.withoutLicense, summary.components),
            label: 'License coverage',
          },
          { value: summary.withoutLicense, label: 'Without a license' },
          { value: summary.vulnerableComponents, label: 'With known vulnerabilities' },
        ],
        4,
      );

      if (content.images.length === 0) {
        callout(doc, 'No SBOM reports in this namespace yet.');
        return;
      }

      section(doc, 'Components by type', 'Share of all components');
      composition(doc, typeParts(summary.byType));

      if (summary.byEcosystem.length > 0) {
        section(doc, 'Components by ecosystem', 'From the package URL');
        bars(
          doc,
          summary.byEcosystem.map((entry) => ({ label: entry.ecosystem, value: entry.components })),
        );
      }

      chapter(
        doc,
        '2. Licenses',
        `${n(summary.licenses.length)} licenses declared by the components`,
      );
      table(
        doc,
        [
          { header: 'License', weight: 58, cell: (row) => ({ text: row.license }) },
          {
            header: 'Components',
            weight: 14,
            align: 'right',
            cell: (row) => ({ text: n(row.components) }),
          },
          {
            header: 'Share',
            weight: 14,
            align: 'right',
            cell: (row) => ({ text: share(row.components, summary.components) }),
          },
          {
            header: 'Images',
            weight: 14,
            align: 'right',
            cell: (row) => ({ text: n(row.images) }),
          },
        ],
        [
          ...summary.licenses,
          ...(summary.withoutLicense > 0
            ? [
                {
                  license: 'No license declared',
                  components: summary.withoutLicense,
                  images: summary.withoutLicenseImages,
                },
              ]
            : []),
        ],
      );

      chapter(
        doc,
        '3. Images and workloads',
        `${n(content.images.length)} images run by ${n(summary.workloads)} workloads`,
      );
      table(
        doc,
        [
          {
            header: 'Image',
            weight: 40,
            cell: (entry) => ({
              text: entry.image.reference,
              mono: true,
              ...(entry.image.digest ? { sub: entry.image.digest } : {}),
            }),
          },
          { header: 'OS', weight: 13, cell: (entry) => ({ text: entry.image.os ?? '-' }) },
          {
            header: 'Components',
            weight: 10,
            align: 'right',
            cell: (entry) => ({ text: n(entry.components.length) }),
          },
          {
            header: 'Workloads',
            weight: 37,
            cell: (entry) => ({ text: entry.workloads.join(', ') || '-' }),
          },
        ],
        content.images,
      );

      chapter(doc, '4. Component inventory', 'Every component of every image, by image');
      content.images.forEach((entry, index) => {
        // The first image starts under the chapter title; each other one on a new page.
        if (index > 0) {
          doc.addPage();
          doc.y = doc.page.margins.top;
        }
        const label = `4.${String(index + 1)} ${entry.image.reference}`;
        doc.outline.addItem(label);
        section(doc, label, `Image ${String(index + 1)} of ${String(content.images.length)}`, 0);
        metaLines(doc, [
          ['Image', entry.image.reference],
          ['Digest', entry.image.digest || '-'],
          ['Operating system', entry.image.os ?? '-'],
          [
            'Components',
            `${n(entry.components.length)} (${n(entry.image.dependencies)} dependency relations)`,
          ],
          ['Scanner', entry.image.scanner ?? '-'],
          ['Scanned', formatDate(new Date(entry.image.scannedAt))],
          ['Workloads', entry.workloads.join(', ') || '-'],
        ]);
        table(
          doc,
          [
            {
              header: 'Component',
              weight: 34,
              cell: (c) => ({
                text: componentName(c),
                bold: true,
                ...(c.purl ? { sub: c.purl } : {}),
              }),
            },
            { header: 'Version', weight: 15, cell: (c) => ({ text: c.version, mono: true }) },
            { header: 'Type', weight: 11, cell: (c) => ({ text: c.type }) },
            { header: 'Ecosystem', weight: 9, cell: (c) => ({ text: c.ecosystem || '-' }) },
            {
              header: 'Licenses',
              weight: 21,
              cell: (c) =>
                c.licenses.length > 0
                  ? { text: c.licenses.join(', ') }
                  : { text: 'none declared', color: MUTED },
            },
            {
              header: 'Known CVEs',
              weight: 10,
              align: 'right',
              cell: (c) =>
                c.vulnerabilities > 0
                  ? { text: n(c.vulnerabilities), bold: true, color: '#b91c1c' }
                  : { text: '0', color: MUTED },
            },
          ],
          entry.components,
          { compact: true },
        );
      });

      chapter(doc, '5. About this report');
      metaLines(doc, [
        [
          'Scope',
          `Every image of ${software} with an SBOM report, and every component of each image, within what ${content.author} can see.`,
        ],
        [
          'Components',
          'Exactly as reported by the Trivy Operator (CycloneDX): name, version, type, package URL, and declared licenses.',
        ],
        [
          'Known CVEs',
          'Findings of the same image whose package name and installed version match the component.',
        ],
        ['License coverage', 'Share of the components that declare at least one license.'],
      ]);
    },
  );
}
