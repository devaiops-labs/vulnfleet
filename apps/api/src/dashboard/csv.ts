import type { FindingDto } from '@vulnfleet/shared';

/**
 * CSV (RFC 4180) with protection against formula injection: a cell that a spreadsheet
 * would evaluate (starting with =, +, -, @, tab, or carriage return) is prefixed with a
 * single quote. Report content comes from cluster workloads and is untrusted.
 */
const FORMULA_START = /^[=+\-@\t\r]/;

export function csvCell(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) return '';
  let text = String(value);
  if (typeof value === 'string' && FORMULA_START.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) || text !== text.trim() ? `"${text.replace(/"/g, '""')}"` : text;
}

export function csvRow(values: readonly (string | number | boolean | null | undefined)[]): string {
  return `${values.map(csvCell).join(',')}\r\n`;
}

/** Columns of a findings CSV (export and emailed reports). */
export const FINDING_CSV_COLUMNS = [
  'cluster',
  'namespace',
  'resource_kind',
  'resource_name',
  'container',
  'image',
  'vulnerability_id',
  'severity',
  'score',
  'package',
  'ecosystem',
  'package_purl',
  'installed_version',
  'fixed_version',
  'fix_available',
  'title',
  'link',
  'published_at',
  'last_modified_at',
  'os',
  'scanned_at',
] as const;

/** UTF-8 BOM, so spreadsheet tools detect the encoding, and the header row. */
export const FINDING_CSV_HEADER = `\uFEFF${csvRow(FINDING_CSV_COLUMNS)}`;

export function findingCsvRow(f: FindingDto): string {
  return csvRow([
    f.clusterName,
    f.namespace,
    f.resourceKind,
    f.resourceName,
    f.containerName,
    f.image,
    f.vulnerabilityId,
    f.severity,
    f.score,
    f.packageName,
    f.packageEcosystem,
    f.packagePurl,
    f.installedVersion,
    f.fixedVersion,
    f.hasFix ? 'yes' : 'no',
    f.title,
    f.primaryLink,
    f.publishedAt,
    f.lastModifiedAt,
    f.os,
    f.scannedAt,
  ]);
}
