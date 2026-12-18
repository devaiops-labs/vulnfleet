import { describe, expect, it } from 'vitest';
import {
  MAX_CHECKS_PER_REPORT,
  parseConfigAuditReport,
} from '../../src/sync/config-audit-report.js';
import { loadReport } from '../helpers/fixtures.js';

describe('parseConfigAuditReport', () => {
  it('normalizes a report: resource, scanner, counts, and failed checks only', () => {
    const parsed = parseConfigAuditReport(loadReport('config-payments-api'), 'configauditreports');
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const report = parsed.report;
    expect(report).toMatchObject({
      scope: 'NAMESPACED',
      namespace: 'payments',
      name: 'replicaset-payments-api-7d9f8b6c5',
      resourceKind: 'ReplicaSet',
      resourceName: 'payments-api-7d9f8b6c5',
      resourceNamespace: 'payments',
      workloadKey: 'payments-api',
      scannerName: 'Trivy',
      scannerVersion: '0.69.3',
      counts: { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 1, UNKNOWN: 0 },
      passedChecks: 1,
      duplicateChecks: 1,
      droppedChecks: 0,
      unknownSeverities: 0,
    });
    expect(report.checks.map((check) => check.checkId)).toEqual([
      'KSV017',
      'KSV001',
      'KSV012',
      'KSV021',
    ]);
    expect(report.checks[0]).toMatchObject({
      title: 'Privileged container',
      category: 'Kubernetes Security Check',
      severity: 'HIGH',
      remediation: "Change 'containers[].securityContext.privileged' to 'false'.",
    });
    expect(report.checks[0]?.messages).toContain("should set 'securityContext.privileged'");
    expect(report.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('keeps a report whose checks all passed, with no failed checks', () => {
    const parsed = parseConfigAuditReport(
      loadReport('config-payments-worker'),
      'configauditreports',
    );
    expect(parsed.ok && parsed.report.checks).toEqual([]);
    expect(parsed.ok && parsed.report.passedChecks).toBe(2);
  });

  it('stores an unknown severity as UNKNOWN and fills defaults of optional fields', () => {
    const parsed = parseConfigAuditReport(loadReport('config-shop-role'), 'configauditreports');
    if (!parsed.ok) throw new Error('expected a valid report');
    expect(parsed.report.unknownSeverities).toBe(1);
    const custom = parsed.report.checks.find((check) => check.checkId === 'KSV-CUSTOM-1');
    expect(custom).toMatchObject({
      severity: 'UNKNOWN',
      description: '',
      remediation: '',
      title: 'Custom policy with an unknown severity',
    });
  });

  it('reads cluster-scoped reports with an empty namespace', () => {
    const parsed = parseConfigAuditReport(
      loadReport('config-cluster-role'),
      'clusterconfigauditreports',
    );
    expect(parsed.ok && parsed.report).toMatchObject({
      scope: 'CLUSTER',
      namespace: '',
      resourceNamespace: '',
      resourceKind: 'ClusterRole',
      resourceName: 'ops-superuser',
      counts: { CRITICAL: 1 },
    });
  });

  it('rejects an invalid report with its key and issues that carry no value', () => {
    const parsed = parseConfigAuditReport(
      loadReport('config-invalid-missing-timestamp'),
      'configauditreports',
    );
    expect(parsed.ok).toBe(false);
    if (parsed.ok) return;
    expect(parsed.key).toEqual({
      namespace: 'payments',
      name: 'replicaset-payments-broken-6b7c8d9f5',
    });
    expect(parsed.issues).toEqual(['report.updateTimestamp: invalid_type']);
  });

  it('rejects a namespaced report without a namespace and garbage input', () => {
    const report = loadReport('config-payments-api');
    delete report.metadata.namespace;
    expect(parseConfigAuditReport(report, 'configauditreports')).toMatchObject({
      ok: false,
      key: undefined,
    });
    expect(parseConfigAuditReport('nope', 'configauditreports')).toMatchObject({ ok: false });
  });

  it('bounds the failed checks of one report', () => {
    const report = loadReport('config-payments-api') as unknown as {
      report: { checks: unknown[] };
    };
    report.report.checks = Array.from({ length: MAX_CHECKS_PER_REPORT + 5 }, (_, i) => ({
      checkID: `KSV${String(i)}`,
      severity: 'LOW',
      success: false,
    }));
    const parsed = parseConfigAuditReport(report, 'configauditreports');
    expect(parsed.ok && parsed.report.checks.length).toBe(MAX_CHECKS_PER_REPORT);
    expect(parsed.ok && parsed.report.droppedChecks).toBe(5);
  });
});
