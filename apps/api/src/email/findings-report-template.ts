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
  /** The Findings page with the same filters, when PUBLIC_URL is set. */
  link: string | null;
  /** Base URL of the portal (PUBLIC_URL), for links to vulnerabilities. */
  portalUrl: string | null;
  attachmentName: string | null;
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

function cluster(content: FindingsReportContent): string {
  return content.clusterDisplayName === content.clusterName
    ? content.clusterName
    : `${content.clusterDisplayName} (${content.clusterName})`;
}

function truncationText(content: FindingsReportContent): string {
  const shown = content.top.length;
  const total = content.totals.occurrences;
  const where = content.link ? 'in the portal' : `in ${content.productName}`;
  const attached = content.attachmentName ? ' and in the attached CSV' : '';
  return shown < total
    ? `Showing the ${n(shown)} most severe of ${n(total)} findings. The full report is ${where}${attached}.`
    : `All ${n(total)} ${total === 1 ? 'finding' : 'findings'} are listed. The full report is ${where}${attached}.`;
}

/** Plain-text alternative of the message, for clients that do not show HTML. */
export function renderReportText(content: FindingsReportContent): string {
  const t = content.totals;
  const lines = [
    `Findings report from ${content.productName}`,
    '',
    `Cluster: ${cluster(content)}`,
    `Namespace: ${content.namespace}`,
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
  if (content.link) lines.push('', `Full report: ${content.link}`);
  lines.push('', `Sent by ${content.productName} at the request of ${content.sender}.`, '');
  return lines.join('\n');
}

/**
 * HTML body: tables and inline styles only, as email clients require. Every value comes
 * from reports, the branding, or the sender, and is escaped; links point only to the
 * portal (PUBLIC_URL), never to addresses taken from reports.
 */
export function renderReportHtml(content: FindingsReportContent): string {
  const e = escapeHtml;
  const accent =
    content.accentColor && HEX.test(content.accentColor) ? content.accentColor : '#2563eb';
  const accentInk =
    content.accentForeground && HEX.test(content.accentForeground)
      ? content.accentForeground
      : '#ffffff';
  const t = content.totals;
  const muted = 'color:#6b7280;font-size:12px;';
  const cell = 'padding:9px 10px;border-bottom:1px solid #eef0f3;vertical-align:top;';
  const th = `text-align:left;${muted}font-weight:600;background:#f9fafb;padding:8px 10px;border-bottom:1px solid #e5e7eb;`;

  const meta = [
    ['Cluster', cluster(content)],
    ['Namespace', content.namespace],
    ...content.filters.map((filter): [string, string] => {
      const [label, ...rest] = filter.split(': ');
      return [label ?? '', rest.join(': ')];
    }),
    ['Generated', `${formatGenerated(content.generatedAt)} by ${content.sender}`],
  ]
    .map(
      ([label, value]) =>
        `<tr><td style="${muted}font-size:13px;padding:2px 16px 2px 0;white-space:nowrap;">${e(label ?? '')}</td><td style="font-size:13px;color:#111827;padding:2px 0;">${e(value ?? '')}</td></tr>`,
    )
    .join('');

  const tile = (value: number, label: string, color = '#111827') =>
    `<td style="padding:0 4px;" width="20%"><div style="border:1px solid #e5e7eb;border-radius:6px;padding:10px 12px;"><div style="font-size:22px;font-weight:700;color:${color};">${n(value)}</div><div style="${muted}">${e(label)}</div></div></td>`;
  const tiles = [
    tile(t.occurrences, 'Occurrences'),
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
<td style="${cell}padding-left:24px;white-space:nowrap;"><span style="display:inline-block;border:1px solid ${s.ink};background:${s.tint};color:${s.ink};font-weight:600;font-size:12px;border-radius:4px;padding:1px 6px;">${s.mark} ${SEVERITY_LABEL[f.severity]}</span>${f.score === null ? '' : `<div style="${muted}margin-top:2px;">Score ${f.score.toFixed(1)}</div>`}</td>
<td style="${cell}font-size:13px;">${vulnerabilityLink(f.vulnerabilityId)}${f.title ? `<div style="${muted}margin-top:2px;">${e(f.title)}</div>` : ''}</td>
<td style="${cell}font-size:13px;"><span style="font-family:${MONO};font-size:12px;">${e(f.packageName)}</span>${f.packageEcosystem ? ` <span style="font-size:11px;border:1px solid #d1d5db;border-radius:3px;padding:0 4px;color:#4b5563;white-space:nowrap;">${e(f.packageEcosystem)}</span>` : ''}<div style="${muted}margin-top:2px;font-family:${MONO};">${e(f.installedVersion || '-')} ${fix}</div></td>
<td style="${cell}font-size:13px;">${e(f.resourceName)}<div style="${muted}margin-top:2px;">${e(f.resourceKind)}${f.containerName ? ` &middot; ${e(f.containerName)}` : ''}</div></td>
<td style="${cell}padding-right:24px;font-family:${MONO};font-size:12px;word-break:break-all;">${e(f.image)}</td>
</tr>`;
    })
    .join('');

  const table =
    content.top.length > 0
      ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">
<tr><th style="${th}padding-left:24px;">Severity</th><th style="${th}">Vulnerability</th><th style="${th}">Package</th><th style="${th}">Workload</th><th style="${th}padding-right:24px;">Image</th></tr>
${rows}</table>
<div style="font-size:13px;color:#374151;padding:12px 24px;background:#fffbeb;border-top:1px solid #fde68a;border-bottom:1px solid #fde68a;">${e(truncationText(content))}</div>`
      : `<div style="padding:16px 24px;font-size:14px;color:#374151;border-top:1px solid #e5e7eb;">No findings match these filters.</div>`;

  const button = content.link
    ? `<div style="padding:18px 24px;text-align:center;"><a href="${e(content.link)}" style="display:inline-block;background:${accent};color:${accentInk};text-decoration:none;font-weight:600;padding:10px 16px;border-radius:6px;font-size:14px;">Open the full report in ${e(content.productName)}</a><div style="${muted}margin-top:8px;word-break:break-all;">${e(content.link)}</div></div>`
    : '';

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${e(content.productName)} findings report</title></head>
<body style="margin:0;padding:0;background:#f6f7f9;font-family:${FONT};color:#1f2937;">
<div style="padding:24px 12px;">
<div style="max-width:980px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;">
<div style="padding:18px 24px;border-bottom:1px solid #e5e7eb;">
<div style="font-size:20px;font-weight:700;color:#111827;">Findings report</div>
<div style="${muted}font-size:13px;">${e(content.productName)}${content.tagline ? ` &middot; ${e(content.tagline)}` : ''}</div>
</div>
<div style="padding:18px 24px;">
<table role="presentation" cellpadding="0" cellspacing="0">${meta}</table>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:14px;margin-left:-4px;"><tr>${tiles}</tr></table>
${content.note ? `<div style="background:#f9fafb;border-left:3px solid ${accent};padding:10px 12px;font-size:13px;margin-top:14px;"><b>Note from ${e(content.sender)}:</b> ${e(content.note)}</div>` : ''}
</div>
${table}
${button}
<div style="font-size:11.5px;color:#9ca3af;padding:14px 24px;border-top:1px solid #e5e7eb;">Sent by ${e(content.productName)} at the request of ${e(content.sender)}. It only covers what they can see in the portal.</div>
</div></div></body></html>
`;
}
