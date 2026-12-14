import type { Severity } from '@vulnfleet/shared';

/**
 * Severities of exposed secrets, most severe first (docs/adr/0023). Every one is shown: the
 * counted severities of the vulnerability settings do not apply to secrets. Unknown only
 * appears when a report used a value outside the CRD.
 */
export const SECRET_SEVERITIES: readonly Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export function secretSeverities(counts?: Record<Severity, number>): readonly Severity[] {
  return counts && counts.UNKNOWN > 0 ? [...SECRET_SEVERITIES, 'UNKNOWN'] : SECRET_SEVERITIES;
}
