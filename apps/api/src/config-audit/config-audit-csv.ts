import type { ConfigAuditFindingDto } from '@vulnfleet/shared';
import { csvRow } from '../dashboard/csv.js';

/** Columns of the config audit CSV: one row per failed check of a resource. */
export const CONFIG_AUDIT_CSV_COLUMNS = [
  'cluster',
  'namespace',
  'resource_kind',
  'resource_name',
  'severity',
  'check_id',
  'title',
  'category',
  'messages',
  'description',
  'remediation',
  'scanned_at',
] as const;

/** UTF-8 BOM, so spreadsheet tools detect the encoding, and the header row. */
export const CONFIG_AUDIT_CSV_HEADER = `\uFEFF${csvRow(CONFIG_AUDIT_CSV_COLUMNS)}`;

export function configAuditCsvRow(check: ConfigAuditFindingDto): string {
  return csvRow([
    check.clusterName,
    check.namespace,
    check.resourceKind,
    check.resourceName,
    check.severity,
    check.checkId,
    check.title,
    check.category,
    check.messages,
    check.description,
    check.remediation,
    check.scannedAt,
  ]);
}
