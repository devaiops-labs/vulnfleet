import type { FindingDto, Severity } from '@vulnfleet/shared';

/** Most findings listed in the body of an emailed report; the CSV and the portal have all. */
export const REPORT_TABLE_MAX_ROWS = 50;

export const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  UNKNOWN: 'Unknown',
};

/**
 * Severity colors of the web (index.css, light theme), as text on a tinted badge. The
 * label is always printed next to the mark: severity is never conveyed by color alone.
 */
const SEVERITY_STYLE: Record<Severity, { ink: string; tint: string; mark: string }> = {
  CRITICAL: { ink: '#b91c1c', tint: '#fef2f2', mark: '■' },
  HIGH: { ink: '#c2410c', tint: '#fff7ed', mark: '▲' },
  MEDIUM: { ink: '#a16207', tint: '#fefce8', mark: '◆' },
  LOW: { ink: '#1d4ed8', tint: '#eff6ff', mark: '●' },
  UNKNOWN: { ink: '#4b5563', tint: '#f3f4f6', mark: '○' },
};

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  UNKNOWN: 4,
};

export interface FindingsReportContent {
  productName: string;
  tagline: string;
  /** #rrggbb from the branding, or null for the default blue. */
  accentColor: string | null;
  accentForeground: string | null;
  clusterName: string;
  clusterDisplayName: string;
  namespace: string;
  /** "Severity: Critical, High", ... */
  filters: string[];
  generatedAt: Date;
  sender: string;
  note: string | null;
  totals: {
    occurrences: number;
    unique: number;
    fixable: number;
    bySeverity: Record<Severity, number>;
  };
  /** Severities to show in the totals (the counted ones, most severe first). */
  severities: readonly Severity[];
  /** The most severe findings, at most REPORT_TABLE_MAX_ROWS (see mostSevere()). */
  top: FindingDto[];
  /** Images with the most findings, of all the findings of the report (at most 5). */
  topImages: { label: string; findings: number }[];
  /** Packages with the most findings, of all the findings of the report (at most 5). */
  topPackages: { label: string; findings: number }[];
  /** Base URL of the portal (PUBLIC_URL), for links to vulnerabilities. */
  portalUrl: string | null;
  attachmentName: string | null;
  /** Content id of the Branding logo attached to the email, or null (built-in mark). */
  logoCid?: string | null;
}

/** Counts by key, keeping the `limit` largest (ties by label). */
export class TopCounter {
  private readonly counts = new Map<string, number>();

  add(key: string): void {
    this.counts.set(key, (this.counts.get(key) ?? 0) + 1);
  }

  top(limit = 5): { label: string; findings: number }[] {
    return [...this.counts]
      .map(([label, findings]) => ({ label, findings }))
      .sort((a, b) => b.findings - a.findings || a.label.localeCompare(b.label))
      .slice(0, limit);
  }
}

/** Most severe first, then highest score, then id: the order of the Findings page. */
export function compareBySeverity(a: FindingDto, b: FindingDto): number {
  return (
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    (b.score ?? -1) - (a.score ?? -1) ||
    a.vulnerabilityId.localeCompare(b.vulnerabilityId) ||
    a.resourceName.localeCompare(b.resourceName)
  );
}

/** Keeps the `limit` most severe findings, without sorting everything. */
export class MostSevere {
  private readonly items: FindingDto[] = [];

  constructor(private readonly limit = REPORT_TABLE_MAX_ROWS) {}

  add(finding: FindingDto): void {
    if (this.items.length === this.limit) {
      const last = this.items[this.items.length - 1];
      if (last && compareBySeverity(finding, last) >= 0) return;
      this.items.pop();
    }
    const index = this.items.findIndex((item) => compareBySeverity(finding, item) < 0);
    if (index === -1) this.items.push(finding);
    else this.items.splice(index, 0, finding);
  }

  get list(): FindingDto[] {
    return [...this.items];
  }
}

/** Escapes text for HTML element content and attribute values. */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const dateFormat = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
  timeZone: 'UTC',
});
const numberFormat = new Intl.NumberFormat('en-US');
const n = (value: number) => numberFormat.format(value);

export function formatGenerated(date: Date): string {
  return `${dateFormat.format(date)} UTC`;
}

const HEX = /^#[0-9a-f]{6}$/i;
const FONT = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
const MONO = "ui-monospace,SFMono-Regular,Consolas,'Liberation Mono',monospace";

function truncationText(content: FindingsReportContent): string {
  const shown = content.top.length;
  const total = content.totals.occurrences;
  const attached = content.attachmentName ? ` All of them are in the attached CSV.` : '';
  return shown < total
    ? `Showing the ${n(shown)} most severe of ${n(total)} findings.${attached}`
    : `All ${n(total)} ${total === 1 ? 'finding is' : 'findings are'} listed.${attached}`;
}

/** Filters as label/value pairs ("Severity", "Critical, High"). */
function filterLines(content: FindingsReportContent): [string, string][] {
  return content.filters.map((filter): [string, string] => {
    const [label, ...rest] = filter.split(': ');
    return [label ?? '', rest.join(': ')];
  });
}

/** Plain-text alternative of the message, for clients that do not show HTML. */
export function renderReportText(content: FindingsReportContent): string {
  const t = content.totals;
  const lines = [
    `Vulnerability report: ${content.namespace}`,
    '',
    `Project: ${content.namespace}`,
    ...content.filters,
    `Generated: ${formatGenerated(content.generatedAt)} by ${content.sender}`,
    '',
    `Findings (occurrences): ${n(t.occurrences)}`,
    `Unique vulnerabilities: ${n(t.unique)}`,
    ...content.severities.map(
      (severity) => `  ${SEVERITY_LABEL[severity]}: ${n(t.bySeverity[severity])}`,
    ),
    `With a fix available: ${n(t.fixable)}`,
    ...(content.note ? ['', `Note from ${content.sender}:`, content.note] : []),
  ];
  if (content.topImages.length > 0) {
    lines.push('', 'Most affected images:');
    for (const entry of content.topImages) lines.push(`  ${n(entry.findings)}  ${entry.label}`);
    lines.push('', 'Most affected packages:');
    for (const entry of content.topPackages) lines.push(`  ${n(entry.findings)}  ${entry.label}`);
  }
  if (content.top.length > 0) {
    lines.push('', 'Most severe findings:', '');
    for (const f of content.top) {
      const fix = f.fixedVersion ? ` -> ${f.fixedVersion}` : ' (no fix yet)';
      lines.push(
        `- ${SEVERITY_LABEL[f.severity]}${f.score === null ? '' : ` ${f.score.toFixed(1)}`}  ${f.vulnerabilityId}  ${f.packageName} ${f.installedVersion}${fix}`,
        `  ${f.resourceKind} ${f.resourceName}${f.containerName ? ` (${f.containerName})` : ''}, ${f.image}`,
      );
    }
    lines.push('', truncationText(content));
  } else {
    lines.push('', 'No findings match these filters.');
  }
  lines.push('', `Sent at the request of ${content.sender}. It only covers what they can see.`, '');
  return lines.join('\n');
}

/**
 * HTML body, with the layout of the PDF (docs/adr/0022): the Branding logo, the namespace
 * as the project, the facts, the totals, the share of each severity, the most affected
 * images and packages, and the most severe findings. Tables and inline styles only, as
 * email clients require. Every value comes from reports, the branding, or the sender, and
 * is escaped; links point only to the portal (PUBLIC_URL), never to addresses taken from
 * reports. No product name and no cluster name: the report is about the project.
 */
export function renderReportHtml(content: FindingsReportContent): string {
  const e = escapeHtml;
  const accent =
    content.accentColor && HEX.test(content.accentColor) ? content.accentColor : '#2563eb';
  const t = content.totals;
  const muted = 'color:#6b7280;font-size:12px;';
  const cell = 'padding:9px 10px;border-bottom:1px solid #eef0f3;vertical-align:top;';
  const th = `text-align:left;${muted}font-weight:600;background:#f9fafb;padding:8px 10px;border-bottom:1px solid #e5e7eb;text-transform:uppercase;letter-spacing:0.03em;font-size:11px;`;
  const heading = (text: string, meta = '') =>
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:20px;"><tr><td style="font-size:15px;font-weight:700;color:#111827;">${e(text)}</td><td style="${muted}text-align:right;">${e(meta)}</td></tr></table>`;

  const logo = content.logoCid
    ? `<img src="cid:${e(content.logoCid)}" alt="" height="36" style="display:block;height:36px;max-width:220px;border:0;">`
    : // The built-in mark (the favicon), drawn with HTML: SVG is not shown by many clients.
      `<div style="width:36px;height:36px;line-height:36px;border-radius:8px;background:#0f172a;color:#38bdf8;font-weight:800;font-size:20px;text-align:center;font-family:${FONT};">V</div>`;

  const facts = (
    [
      ['Project', content.namespace],
      ...filterLines(content),
      ['Generated', formatGenerated(content.generatedAt)],
      ['Prepared by', content.sender],
    ] as [string, string][]
  )
    .map(
      ([label, value]) =>
        `<tr><td style="${muted}font-size:13px;padding:2px 16px 2px 0;white-space:nowrap;">${e(label)}</td><td style="font-size:13px;color:#111827;padding:2px 0;">${e(value)}</td></tr>`,
    )
    .join('');

  const tile = (value: number, label: string, color = '#111827') =>
    `<td style="padding:0 4px;" width="20%"><div style="border:1px solid #e5e7eb;border-radius:6px;padding:10px 12px;"><div style="font-size:22px;font-weight:700;color:${color};">${n(value)}</div><div style="${muted}">${e(label)}</div></div></td>`;
  const tiles = [
    tile(t.occurrences, 'Findings'),
    tile(t.unique, 'Unique vulnerabilities'),
    ...content.severities.map((severity) =>
      tile(
        t.bySeverity[severity],
        `${SEVERITY_STYLE[severity].mark} ${SEVERITY_LABEL[severity]}`,
        SEVERITY_STYLE[severity].ink,
      ),
    ),
    tile(t.fixable, 'With a fix available'),
  ].join('');

  // The share of each severity: one bar in parts, with a legend (never color alone).
  const counted = content.severities.filter((severity) => t.bySeverity[severity] > 0);
  const severityTotal = counted.reduce((sum, severity) => sum + t.bySeverity[severity], 0);
  const severityBar =
    severityTotal > 0
      ? `${heading('Findings by severity', 'Share of the findings')}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:8px;border-collapse:separate;border-spacing:2px 0;"><tr>${counted
          .map(
            (severity) =>
              `<td width="${Math.max(1, Math.round((t.bySeverity[severity] / severityTotal) * 100))}%" style="height:12px;background:${SEVERITY_STYLE[severity].ink};font-size:0;line-height:0;">&nbsp;</td>`,
          )
          .join('')}</tr></table>
<div style="margin-top:6px;font-size:12px;color:#374151;">${counted
          .map(
            (severity) =>
              `<span style="white-space:nowrap;margin-right:14px;"><span style="color:${SEVERITY_STYLE[severity].ink};">${SEVERITY_STYLE[severity].mark}</span> ${SEVERITY_LABEL[severity]} ${n(t.bySeverity[severity])} (${((t.bySeverity[severity] / severityTotal) * 100).toFixed(1)}%)</span>`,
          )
          .join('')}</div>`
      : '';

  const ranking = (
    title: string,
    entries: { label: string; findings: number }[],
    mono: boolean,
  ) => {
    if (entries.length === 0) return '';
    const max = Math.max(...entries.map((entry) => entry.findings));
    return `${heading(title, 'Findings')}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:6px;">${entries
      .map(
        (entry) =>
          `<tr><td style="font-size:12px;color:#111827;padding:3px 10px 3px 0;word-break:break-all;${mono ? `font-family:${MONO};` : ''}" width="45%">${e(entry.label)}</td><td style="padding:3px 0;"><div style="height:8px;border-radius:2px;background:${accent};width:${Math.max(2, Math.round((entry.findings / max) * 100))}%;"></div></td><td style="font-size:12px;color:#6b7280;text-align:right;padding:3px 0 3px 10px;" width="50">${n(entry.findings)}</td></tr>`,
      )
      .join('')}</table>`;
  };

  const vulnerabilityLink = (id: string) =>
    content.portalUrl
      ? `<a href="${e(`${content.portalUrl}/vulnerabilities/${encodeURIComponent(id)}`)}" style="color:#111827;font-weight:600;text-decoration:none;">${e(id)}</a>`
      : `<span style="color:#111827;font-weight:600;">${e(id)}</span>`;

  const rows = content.top
    .map((f) => {
      const s = SEVERITY_STYLE[f.severity];
      const fix = f.fixedVersion
        ? `<span style="color:#15803d;">&rarr; ${e(f.fixedVersion)}</span>`
        : '<span style="color:#6b7280;">no fix yet</span>';
      return `<tr>
<td style="${cell}padding-left:28px;white-space:nowrap;"><span style="display:inline-block;border:1px solid ${s.ink};background:${s.tint};color:${s.ink};font-weight:600;font-size:12px;border-radius:4px;padding:1px 6px;">${s.mark} ${SEVERITY_LABEL[f.severity]}</span>${f.score === null ? '' : `<div style="${muted}margin-top:2px;">Score ${f.score.toFixed(1)}</div>`}</td>
<td style="${cell}font-size:13px;">${vulnerabilityLink(f.vulnerabilityId)}${f.title ? `<div style="${muted}margin-top:2px;">${e(f.title)}</div>` : ''}</td>
<td style="${cell}font-size:13px;"><span style="font-family:${MONO};font-size:12px;">${e(f.packageName)}</span>${f.packageEcosystem ? ` <span style="font-size:11px;border:1px solid #d1d5db;border-radius:3px;padding:0 4px;color:#4b5563;white-space:nowrap;">${e(f.packageEcosystem)}</span>` : ''}<div style="${muted}margin-top:2px;font-family:${MONO};">${e(f.installedVersion || '-')} ${fix}</div></td>
<td style="${cell}font-size:13px;">${e(f.resourceName)}<div style="${muted}margin-top:2px;">${e(f.resourceKind)}${f.containerName ? ` &middot; ${e(f.containerName)}` : ''}</div></td>
<td style="${cell}padding-right:28px;font-family:${MONO};font-size:12px;word-break:break-all;">${e(f.image)}</td>
</tr>`;
    })
    .join('');

  const findings =
    content.top.length > 0
      ? `<div style="padding:0 28px;">${heading('Most severe findings', `${n(content.top.length)} of ${n(t.occurrences)}, by severity and score`)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin-top:8px;">
<tr><th style="${th}padding-left:28px;">Severity</th><th style="${th}">Vulnerability</th><th style="${th}">Package</th><th style="${th}">Workload</th><th style="${th}padding-right:28px;">Image</th></tr>
${rows}</table>
<div style="font-size:13px;color:#374151;padding:12px 28px;background:#f9fafb;border-bottom:1px solid #e5e7eb;">${e(truncationText(content))}</div>`
      : `<div style="padding:16px 28px;font-size:14px;color:#374151;border-top:1px solid #e5e7eb;">No findings match these filters.</div>`;

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Vulnerability report: ${e(content.namespace)}</title></head>
<body style="margin:0;padding:0;background:#f6f7f9;font-family:${FONT};color:#1f2937;">
<div style="padding:24px 12px;">
<div style="max-width:980px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-top:4px solid ${accent};border-radius:8px;overflow:hidden;">
<div style="padding:20px 28px 0;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td>${logo}</td><td style="${muted}text-align:right;">${e(content.tagline)}</td></tr></table>
<div style="margin-top:22px;font-size:11px;font-weight:700;letter-spacing:0.12em;color:${accent};">VULNERABILITY REPORT</div>
<div style="font-size:30px;font-weight:700;color:#111827;margin-top:2px;">${e(content.namespace)}</div>
<div style="font-size:14px;color:#6b7280;margin-top:2px;">Vulnerabilities found by the Trivy Operator in the images of this project</div>
</div>
<div style="padding:16px 28px 20px;">
<div style="border-top:1px solid #e5e7eb;padding-top:12px;"><table role="presentation" cellpadding="0" cellspacing="0">${facts}</table></div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:14px;margin-left:-4px;"><tr>${tiles}</tr></table>
${content.note ? `<div style="background:#f9fafb;border-left:3px solid ${accent};padding:10px 12px;font-size:13px;margin-top:14px;"><b>Note from ${e(content.sender)}:</b> ${e(content.note)}</div>` : ''}
${severityBar}
${ranking('Most affected images', content.topImages, true)}
${ranking('Most affected packages', content.topPackages, true)}
</div>
${findings}
<div style="font-size:11.5px;color:#9ca3af;padding:14px 28px;">Sent at the request of ${e(content.sender)}. It only covers what they can see.</div>
</div></div></body></html>
`;
}
