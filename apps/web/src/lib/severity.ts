import { SEVERITIES, type Severity, type SeverityCounts } from '@vulnfleet/shared';

export { SEVERITIES };
export type { Severity };

export const SEVERITY_LABEL: Record<Severity, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  UNKNOWN: 'Unknown',
};

/** CSS custom property of each severity (index.css). Text never uses it: marks only. */
export const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: 'var(--sev-critical)',
  HIGH: 'var(--sev-high)',
  MEDIUM: 'var(--sev-medium)',
  LOW: 'var(--sev-low)',
  UNKNOWN: 'var(--sev-unknown)',
};

/** Text color printed on a block of each severity color (index.css). */
export const SEVERITY_INK: Record<Severity, string> = {
  CRITICAL: 'var(--sev-critical-ink)',
  HIGH: 'var(--sev-high-ink)',
  MEDIUM: 'var(--sev-medium-ink)',
  LOW: 'var(--sev-low-ink)',
  UNKNOWN: 'var(--sev-unknown-ink)',
};

export function severityTotal(counts: SeverityCounts): number {
  return SEVERITIES.reduce((sum, severity) => sum + counts[severity], 0);
}
