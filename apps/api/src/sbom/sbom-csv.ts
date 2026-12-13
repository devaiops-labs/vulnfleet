import type { SbomComponentDto } from '@vulnfleet/shared';
import { csvRow } from '../dashboard/csv.js';

/** Columns of the SBOM components CSV. Licenses are joined with " | ". */
export const SBOM_COMPONENT_CSV_COLUMNS = [
  'component',
  'group',
  'version',
  'type',
  'ecosystem',
  'purl',
  'licenses',
  'image',
  'digest',
  'workloads',
  'clusters',
  'vulnerabilities',
] as const;

export const SBOM_COMPONENT_CSV_HEADER = csvRow(SBOM_COMPONENT_CSV_COLUMNS);

export function sbomComponentCsvRow(component: SbomComponentDto): string {
  return csvRow([
    component.name,
    component.group,
    component.version,
    component.type,
    component.ecosystem,
    component.purl,
    component.licenses.join(' | '),
    component.image,
    component.digest,
    component.workloads,
    component.clusters,
    component.vulnerabilities,
  ]);
}
