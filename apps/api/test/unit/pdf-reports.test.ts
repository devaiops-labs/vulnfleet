import { writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { FindingDto, SbomComponentDto, SbomImageDto, SbomOverview } from '@vulnfleet/shared';
import PDFDocument from 'pdfkit';
import { bars, fitLine, pdfText as printable } from '../../src/common/pdf.js';
import { renderFindingsReportPdf } from '../../src/email/findings-report-pdf.js';
import { makePng } from '../helpers/images.js';
import type { FindingsReportContent } from '../../src/email/findings-report-template.js';
import {
  renderSbomReportPdf,
  summarize,
  typeParts,
  type SbomReportImage,
} from '../../src/sbom/sbom-report-pdf.js';
import { pdfPages, pdfText } from '../helpers/pdf-text.js';

/** VULNFLEET_PDF_DIR=/tmp keeps the PDFs for a look. */
function keep(name: string, pdf: Buffer): void {
  const dir = process.env.VULNFLEET_PDF_DIR;
  if (dir) writeFileSync(`${dir}/${name}`, pdf);
}

let next = 0;
function finding(overrides: Partial<FindingDto> = {}): FindingDto {
  next += 1;
  return {
    id: String(next),
    clusterId: '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f',
    clusterName: 'alpha',
    namespace: 'payments',
    resourceKind: 'Deployment',
    resourceName: 'payments-api',
    containerName: 'api',
    imageId: '7f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f',
    image: 'registry.example.com/acme/payments-api:1.4.2',
    vulnerabilityId: `CVE-2099-${String(next).padStart(4, '0')}`,
    title: 'Synthetic issue in the example library when parsing long headers',
    severity: 'HIGH',
    score: 7.5,
    packageName: 'libexample',
    packageEcosystem: 'deb',
    packagePurl: null,
    installedVersion: '1.0.0',
    fixedVersion: '1.0.1',
    hasFix: true,
    target: null,
    primaryLink: 'https://example.com/advisory',
    publishedAt: null,
    lastModifiedAt: null,
    os: 'debian 12.9',
    scannedAt: '2026-12-01T00:00:00.000Z',
    ...overrides,
  };
}

function content(overrides: Partial<FindingsReportContent> = {}): FindingsReportContent {
  return {
    productName: 'Vulnfleet',
    tagline: 'Every Trivy report. One fleet-wide view.',
    accentColor: '#7c3aed',
    accentForeground: null,
    clusterName: 'alpha',
    clusterDisplayName: 'Alpha production',
    namespace: 'payments',
    filters: ['Severity: Critical, High'],
    generatedAt: new Date('2026-12-13T16:40:00Z'),
    sender: 'Jeferson',
    note: null,
    totals: {
      occurrences: 120,
      unique: 30,
      fixable: 80,
      bySeverity: { CRITICAL: 20, HIGH: 100, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
    },
    severities: ['CRITICAL', 'HIGH'],
    top: [
      finding({ severity: 'CRITICAL', score: 9.8, fixedVersion: null, hasFix: false }),
      ...Array.from({ length: 49 }, () => finding()),
    ],
    topImages: [
      {
        // Long enough to wrap: its row must grow instead of running into the next one.
        label:
          '123456789012.dkr.ecr.eu-central-1.amazonaws.com/example-docker-repository/payments-api-production:1.4.2',
        findings: 90,
      },
      { label: 'registry.example.com/acme/payments-worker:1.4.2', findings: 30 },
    ],
    topPackages: [
      { label: 'libexample (deb)', findings: 100 },
      { label: 'openssl (deb)', findings: 20 },
    ],
    portalUrl: 'https://vulnfleet.example.com',
    attachmentName: null,
    ...overrides,
  };
}

const overview: SbomOverview = {
  totals: {
    images: 12,
    workloads: 30,
    clusters: 2,
    components: 4200,
    uniqueComponents: 1800,
    licenses: 45,
  },
  byType: [
    { type: 'library', components: 3900 },
    { type: 'operating-system', components: 12 },
    { type: 'application', components: 200 },
    { type: 'framework', components: 50 },
    { type: 'file', components: 20 },
    { type: 'container', components: 10 },
    { type: 'firmware', components: 8 },
  ],
  byLicense: [
    { license: 'MIT', components: 1500 },
    { license: 'Apache-2.0', components: 900 },
    { license: 'GPL-2.0-or-later', components: 300 },
  ],
  withoutLicense: 700,
  byEcosystem: [
    { ecosystem: 'npm', components: 2500 },
    { ecosystem: 'deb', components: 900 },
    { ecosystem: 'golang', components: 500 },
  ],
  topComponents: [
    { name: 'zlib', group: null, ecosystems: ['apk', 'deb'], images: 11, versions: 3 },
    { name: 'core', group: '@babel', ecosystems: ['npm'], images: 6, versions: 2 },
  ],
  largestImages: [
    {
      id: '7f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f',
      reference: 'registry.example.com/acme/shop-frontend:3.0.0',
      components: 1900,
      workloads: 4,
    },
  ],
};

function component(index: number, overrides: Partial<SbomComponentDto> = {}): SbomComponentDto {
  return {
    id: String(index),
    name: `lib-${String(index)}`,
    group: '@acme',
    version: `1.0.${String(index)}`,
    type: 'library',
    ecosystem: 'npm',
    purl: `pkg:npm/%40acme/lib-${String(index)}@1.0.${String(index)}`,
    licenses: ['MIT'],
    imageId: '7f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f',
    image: 'registry.example.com/acme/payments-api:1.4.2',
    digest: `sha256:${'1'.repeat(64)}`,
    workloads: 2,
    clusters: 1,
    vulnerabilities: 0,
    ...overrides,
  };
}

function sbomImage(id: string, reference: string, components: number): SbomImageDto {
  const [repository = '', tag = ''] = reference.replace('registry.example.com/', '').split(':');
  return {
    id,
    reference,
    registry: 'registry.example.com',
    repository,
    tag,
    digest: `sha256:${id.slice(0, 1).repeat(64)}`,
    os: 'alpine 3.20.3',
    components,
    dependencies: 40,
    licenses: 2,
    workloads: 2,
    clusters: 1,
    specVersion: '1.6',
    scanner: 'Trivy 0.58.1',
    bomBytes: 50_000,
    scannedAt: '2026-12-13T12:00:00.000Z',
  };
}

const images: SbomReportImage[] = [
  {
    image: sbomImage(
      '11111111-1111-4111-8111-111111111111',
      'registry.example.com/acme/payments-api:1.4.2',
      121,
    ),
    workloads: ['Deployment payments-api (api)', 'Deployment payments-worker (worker)'],
    components: [
      ...Array.from({ length: 120 }, (_, index) => component(index)),
      component(500, {
        name: 'musl',
        group: null,
        type: 'library',
        ecosystem: 'apk',
        purl: 'pkg:apk/alpine/musl@1.2.5',
        licenses: [],
        vulnerabilities: 2,
      }),
    ],
  },
  {
    image: sbomImage(
      '22222222-2222-4222-8222-222222222222',
      'registry.example.com/acme/shop:3.0.0',
      4,
    ),
    workloads: ['Deployment shop (web)'],
    components: [
      component(600, {
        name: 'alpine',
        group: null,
        type: 'operating-system',
        ecosystem: '',
        purl: null,
        licenses: ['MIT'],
      }),
      component(601, { group: null, ecosystem: 'apk', licenses: ['MIT', 'Apache-2.0'] }),
      component(602, { group: null, ecosystem: 'apk', licenses: ['MIT'] }),
      component(603, { group: null, ecosystem: 'apk', licenses: ['Apache-2.0'] }),
    ],
  },
];

describe('PDF text', () => {
  it('keeps Latin-1, folds accents it can, and replaces the rest', () => {
    expect(printable('Relatório São Paulo')).toBe('Relatório São Paulo');
    expect(printable('a\u0000b\tc')).toBe('ab c');
    expect(printable('ŝ → 漢')).toBe('s ? ?');
    expect(printable(null)).toBe('');
  });

  const longImage =
    '123456789012.dkr.ecr.eu-central-1.amazonaws.com/example-docker-repository/example-api-production:1.0.5';

  it('cuts one-line text to its width, with an ellipsis', () => {
    const doc = new PDFDocument({ size: 'A4' });
    doc.font('Helvetica').fontSize(9);
    expect(fitLine(doc, 'short', 200)).toBe('short');
    const cut = fitLine(doc, longImage, 120);
    expect(cut.endsWith('...')).toBe(true);
    expect(longImage.startsWith(cut.slice(0, -3))).toBe(true);
    expect(doc.widthOfString(cut)).toBeLessThanOrEqual(120);
    doc.end();
  });

  it('grows a bar row to fit a label that wraps, so rows never overlap', () => {
    const doc = new PDFDocument({ size: 'A4' });
    const before = doc.y;
    bars(doc, [{ label: longImage, value: 1 }], { labelWidth: 330 });
    // The row (less the 6 points after the chart) holds two lines from its 2-point inset.
    const row = doc.y - before - 6;
    doc.font('Helvetica').fontSize(8.5);
    expect(doc.heightOfString(longImage, { width: 324 })).toBeGreaterThan(
      doc.currentLineHeight(true),
    );
    expect(row).toBeGreaterThanOrEqual(2 + doc.heightOfString(longImage, { width: 324 }));
    doc.end();
  });
});

describe('findings report PDF', () => {
  it('has the header, the totals, and the most severe findings, over pages', async () => {
    const pdf = await renderFindingsReportPdf(content());
    keep('findings-report.pdf', pdf);
    const withLogo = await renderFindingsReportPdf(content(), {
      data: makePng(120, 40, [37, 125, 224]),
    });
    expect(withLogo.toString('latin1')).toContain('/Subtype /Image');
    expect(pdf.subarray(0, 5).toString()).toBe('%PDF-');
    expect(pdfPages(pdf)).toBeGreaterThan(1);
    const text = pdfText(pdf);
    for (const expected of [
      'VULNERABILITY REPORT',
      'Vulnerability report  |  payments',
      'Project',
      'Severity: Critical, High',
      'Prepared by',
      '1. Executive summary',
      'Unique vulnerabilities',
      'With a fix available',
      'Findings by severity',
      'Critical  20 (16.7%)',
      'Most affected images',
      'registry.example.com/acme/payments-worker:1.4.2',
      'Most affected packages',
      'openssl (deb)',
      '2. Most severe findings',
      'The 50 most severe of 120 findings, by severity and score',
      'CVE-2099-',
      'libexample (deb)',
      '1.0.0 (no fix yet)',
      '3. About this report',
      'Page 2 of',
    ]) {
      expect(text).toContain(expected);
    }
    // The project, not the tool or the cluster; no link at the end.
    expect(text).not.toContain('Vulnfleet');
    expect(text).not.toContain('Alpha production');
    expect(text).not.toContain('https://');
    expect(pdf.toString('latin1')).toContain('/Outlines');
  });

  it('says when no finding matches', async () => {
    const pdf = await renderFindingsReportPdf(
      content({
        top: [],
        totals: {
          occurrences: 0,
          unique: 0,
          fixable: 0,
          bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
        },
        topImages: [],
        topPackages: [],
      }),
    );
    expect(pdfPages(pdf)).toBe(2);
    expect(pdfText(pdf)).toContain('No findings match these filters.');
  });
});

describe('SBOM namespace report PDF', () => {
  it('gives each known type a fixed color and sums the others as Other', () => {
    const parts = typeParts(overview.byType);
    expect(parts.map((part) => part.label)).toEqual([
      'library',
      'operating-system',
      'application',
      'framework',
      'file',
      'container',
      'Other',
    ]);
    expect(parts.at(-1)).toEqual({ label: 'Other', value: 8, color: '#a3a3a3' });
    // The color follows the type, not its rank.
    expect(parts.find((part) => part.label === 'operating-system')?.color).toBe('#f47230');
    expect(typeParts([{ type: 'operating-system', components: 1 }])[0]?.color).toBe('#f47230');
  });

  it('summarizes the namespace from every component', () => {
    const summary = summarize(images);
    expect(summary).toMatchObject({
      images: 2,
      workloads: 3,
      components: 125,
      vulnerableComponents: 1,
      withoutLicense: 1,
      withoutLicenseImages: 1,
    });
    expect(summary.licenses[0]).toEqual({ license: 'MIT', components: 123, images: 2 });
    expect(summary.byEcosystem.map((entry) => entry.ecosystem)).toEqual(['npm', 'apk']);
  });

  it('lists every image, workload, license, and component, over pages with bookmarks', async () => {
    const pdf = await renderSbomReportPdf({
      productName: 'Vulnfleet',
      tagline: 'Every Trivy report. One fleet-wide view.',
      accentColor: null,
      logo: null,
      namespace: 'payments',
      generatedAt: new Date('2026-12-13T18:30:00Z'),
      author: 'Jeferson',
      images,
    });
    keep('sbom-report.pdf', pdf);
    expect(pdfPages(pdf)).toBeGreaterThan(3);
    const text = pdfText(pdf);
    for (const expected of [
      'SOFTWARE BILL OF MATERIALS',
      'Software composition report',
      '1. Executive summary',
      '2. Licenses',
      '3. Images and workloads',
      '4. Component inventory',
      '5. About this report',
      'Software bill of materials  |  payments',
      'Prepared by',
      'CycloneDX 1.6',
      'With known vulnerabilities',
      'Components by type',
      'Licenses',
      'No license declared',
      'Images and workloads',
      'Deployment payments-api (api), Deployment payments-worker (worker)',
      '4.1 registry.example.com/acme/payments-api:1.4.2',
      'Image 1 of 2',
      'Image 2 of 2',
      'pkg:npm/%40acme/lib-119@1.0.119',
      '@acme/lib-119',
      'none declared',
      'Known CVEs',
    ]) {
      expect(text).toContain(expected);
    }
    // Every component is listed, not a top N.
    expect(text.match(/@acme\/lib-\d+/g)?.length).toBeGreaterThanOrEqual(120);
    // The namespace is the software: no cluster, no product name, no link, no contents.
    expect(text).not.toMatch(/\bcluster\b/i);
    expect(text).not.toContain('Vulnfleet');
    expect(text).not.toContain('https://');
    expect(text).not.toContain('Contents');
    // Bookmarks for the sections and each image; no logo configured: the built-in mark.
    const raw = pdf.toString('latin1');
    expect(raw).toContain('/Outlines');
    expect(raw).not.toContain('/Subtype /Image');
  });

  it('prints the Branding logo, and names cluster-scoped resources', async () => {
    const pdf = await renderSbomReportPdf({
      productName: 'Acme Security',
      tagline: '',
      accentColor: '#7c3aed',
      logo: { data: makePng(120, 40, [37, 125, 224]) },
      namespace: '',
      generatedAt: new Date('2026-12-13T18:30:00Z'),
      author: 'Jeferson',
      images: [],
    });
    const text = pdfText(pdf);
    expect(text).toContain('Cluster-scoped resources');
    // No product name: the report is about the project.
    expect(text).not.toContain('Acme Security');
    expect(text).toContain('No SBOM reports in this namespace yet.');
    expect(pdf.toString('latin1')).toContain('/Subtype /Image');
  });

  it('falls back to the built-in mark when the logo cannot be read', async () => {
    const pdf = await renderFindingsReportPdf(content(), { data: Buffer.from('not an image') });
    expect(pdf.subarray(0, 5).toString()).toBe('%PDF-');
    expect(pdf.toString('latin1')).not.toContain('/Subtype /Image');
  });
});
