import { describe, expect, it } from 'vitest';
import type { FindingDto } from '@vulnfleet/shared';
import {
  compareBySeverity,
  escapeHtml,
  MostSevere,
  renderReportHtml,
  renderReportText,
  type FindingsReportContent,
} from '../../src/email/findings-report-template.js';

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
    title: 'Synthetic issue',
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
    accentColor: null,
    accentForeground: null,
    clusterName: 'alpha',
    clusterDisplayName: 'Alpha production',
    namespace: 'payments',
    filters: ['Severity: Critical, High'],
    generatedAt: new Date('2026-12-07T23:04:00Z'),
    sender: 'jeferson',
    note: null,
    totals: {
      occurrences: 120,
      unique: 30,
      fixable: 80,
      bySeverity: { CRITICAL: 20, HIGH: 100, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
    },
    severities: ['CRITICAL', 'HIGH'],
    top: [finding({ severity: 'CRITICAL', score: 9.8 }), finding()],
    link: 'https://vulnfleet.example.com/findings?clusterId=x&namespace=payments',
    portalUrl: 'https://vulnfleet.example.com',
    attachmentName: 'report.csv',
    ...overrides,
  };
}

describe('MostSevere', () => {
  it('keeps the most severe findings, in the order of the Findings page', () => {
    const top = new MostSevere(3);
    const items = [
      finding({ severity: 'HIGH', score: 7.0 }),
      finding({ severity: 'CRITICAL', score: 9.1 }),
      finding({ severity: 'HIGH', score: 8.8 }),
      finding({ severity: 'MEDIUM', score: 9.9 }),
      finding({ severity: 'CRITICAL', score: 9.8 }),
      finding({ severity: 'HIGH', score: null }),
    ];
    for (const item of items) top.add(item);
    expect(top.list.map((f) => [f.severity, f.score])).toEqual([
      ['CRITICAL', 9.8],
      ['CRITICAL', 9.1],
      ['HIGH', 8.8],
    ]);
    expect([...items].sort(compareBySeverity).slice(0, 3)).toEqual(top.list);
  });
});

describe('renderReportHtml', () => {
  it('lists the findings with the five columns, the totals, and the link', () => {
    const html = renderReportHtml(content());
    for (const header of ['Severity', 'Vulnerability', 'Package', 'Workload', 'Image']) {
      expect(html).toContain(`>${header}</th>`);
    }
    expect(html).toContain('Showing the 2 most severe of 120 findings');
    expect(html).toContain('and in the attached CSV');
    expect(html).toContain('Open the full report in Vulnfleet');
    expect(html).toContain('https://vulnfleet.example.com/vulnerabilities/CVE-');
    expect(html).toContain('Alpha production (alpha)');
    expect(html).toContain('Dec 7, 2026, 11:04 PM UTC');
    // Severity is spelled out, never shown by color alone.
    expect(html).toContain('■ Critical');
  });

  it('escapes everything that comes from reports, the branding, or the sender', () => {
    const html = renderReportHtml(
      content({
        productName: '<b>Acme</b>',
        note: '<img src=x onerror=alert(1)>',
        accentColor: 'red;background:url(x)',
        top: [
          finding({
            title: '<script>alert(1)</script>',
            packageName: '"><a href="javascript:alert(1)">',
            image: "img'quote",
          }),
        ],
      }),
    );
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain('javascript:alert(1)">');
    expect(html).not.toContain('<b>Acme</b>');
    expect(html).toContain('&lt;script&gt;');
    expect(html).not.toContain('url(x)');
    // Links from reports are never used: only the portal is linked.
    expect(html).not.toContain('https://example.com/advisory');
  });

  it('says when every finding is listed, and when there are none', () => {
    expect(
      renderReportHtml(
        content({
          totals: { ...content().totals, occurrences: 2 },
        }),
      ),
    ).toContain('All 2 findings are listed.');
    expect(renderReportHtml(content({ top: [], link: null }))).toContain(
      'No findings match these filters.',
    );
    expect(renderReportHtml(content({ link: null }))).not.toContain('Open the full report');
  });
});

describe('renderReportText', () => {
  it('has the same content as plain text', () => {
    const text = renderReportText(content({ note: 'Patch this week.' }));
    expect(text).toContain('Cluster: Alpha production (alpha)');
    expect(text).toContain('  Critical: 20');
    expect(text).toContain('Note from jeferson:\nPatch this week.');
    expect(text).toContain('- Critical 9.8  CVE-');
    expect(text).toContain('Showing the 2 most severe of 120 findings.');
    expect(text).toContain(
      'Full report: https://vulnfleet.example.com/findings?clusterId=x&namespace=payments',
    );
  });
});

describe('escapeHtml', () => {
  it('escapes the five special characters', () => {
    expect(escapeHtml(`<a href="x">'&'</a>`)).toBe(
      '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;',
    );
  });
});
