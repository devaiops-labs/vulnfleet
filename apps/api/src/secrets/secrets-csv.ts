import type { SecretFindingDto } from '@vulnfleet/shared';
import { csvRow } from '../dashboard/csv.js';

/** Columns of the exposed secrets CSV. `match` is the masked line, never the secret. */
export const SECRET_CSV_COLUMNS = [
  'cluster',
  'namespace',
  'resource_kind',
  'resource_name',
  'container',
  'image',
  'digest',
  'severity',
  'rule_id',
  'title',
  'category',
  'target',
  'match_masked',
  'scanned_at',
] as const;

/** UTF-8 BOM, so spreadsheet tools detect the encoding, and the header row. */
export const SECRET_CSV_HEADER = `\uFEFF${csvRow(SECRET_CSV_COLUMNS)}`;

export function secretCsvRow(secret: SecretFindingDto): string {
  return csvRow([
    secret.clusterName,
    secret.namespace,
    secret.resourceKind,
    secret.resourceName,
    secret.containerName,
    secret.image,
    secret.digest,
    secret.severity,
    secret.ruleId,
    secret.title,
    secret.category,
    secret.target,
    secret.match,
    secret.scannedAt,
  ]);
}
