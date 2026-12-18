import type { Severity } from '@vulnfleet/shared';

/**
 * Severities of failed config audit checks, most severe first (docs/adr/0024). Every one is
 * shown: the counted severities of the vulnerability settings are about CVEs. Unknown only
 * appears when a report used a value outside Trivy's four.
 */
export const CONFIG_AUDIT_SEVERITIES: readonly Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export function configAuditSeverities(counts?: Record<Severity, number>): readonly Severity[] {
  return counts && counts.UNKNOWN > 0
    ? [...CONFIG_AUDIT_SEVERITIES, 'UNKNOWN']
    : CONFIG_AUDIT_SEVERITIES;
}
