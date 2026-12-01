import { describe, expect, it } from 'vitest';
import {
  normalizeSeverity,
  parseTrivyReport,
  safeLink,
  workloadKeyOf,
} from '../../src/sync/trivy-report.js';
import { loadReport } from '../helpers/fixtures.js';

describe('parseTrivyReport', () => {
  it('normalizes a namespaced report', () => {
    const result = parseTrivyReport(loadReport('payments-api'), 'vulnerabilityreports');
    if (!result.ok) throw new Error(result.issues.join());
    const { report } = result;
    expect(report).toMatchObject({
      scope: 'NAMESPACED',
      namespace: 'payments',
      name: 'replicaset-payments-api-7d9f8b6c5-api',
      resourceKind: 'ReplicaSet',
      resourceName: 'payments-api-7d9f8b6c5',
      containerName: 'api',
      image: { registry: 'registry.example.com', repository: 'acme/payments-api', tag: '1.4.2' },
      counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 1, UNKNOWN: 0 },
      fixableCount: 2,
    });
    expect(report.findings).toHaveLength(4);
    expect(report.findings[1]).toMatchObject({ fixedVersion: null, hasFix: false });
    expect(report.catalog.map((entry) => entry.id)).toContain('CVE-2099-0001');
  });

  it('keeps versions, package URLs, and image details of a real ECR report', () => {
    // A Trivy Operator 0.69 report from EKS (registry account and repository anonymized):
    // empty "target", empty "links", epoch-prefixed RPM versions, and a Maven package.
    const result = parseTrivyReport(loadReport('keycloak-ecr'), 'vulnerabilityreports');
    if (!result.ok) throw new Error(result.issues.join());
    const { report } = result;
    expect(report).toMatchObject({
      namespace: 'identity',
      resourceKind: 'ReplicaSet',
      resourceName: 'keycloak-6b8f9c7d5',
      containerName: 'keycloak',
      image: {
        registry: '123456789012.dkr.ecr.us-east-1.amazonaws.com',
        repository: 'example/keycloak',
        tag: '26.8.2',
        digest: 'sha256:9a535ae7a4286e5e0f2aa4cbf1a8abdab2cffdef8281506bf3cf9573a661739a',
      },
      osFamily: 'redhat',
      osName: '9.9',
      scannerName: 'Trivy',
      scannerVersion: '0.69.3',
      counts: { CRITICAL: 1, HIGH: 5, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      fixableCount: 6,
    });
    expect(report.findings).toHaveLength(6);
    expect(report.findings[0]).toEqual({
      vulnerabilityId: 'CVE-2026-114938',
      severity: 'CRITICAL',
      score: 9.8,
      packageName: 'java-21-openjdk-headless',
      installedVersion: '1:21.0.13.0.9-1.2.el9',
      fixedVersion: '1:21.0.13.1.2-1.2.el9',
      hasFix: true,
      target: null,
      packageClass: null,
      packageType: null,
      packagePath: null,
      packagePurl:
        'pkg:rpm/redhat/java-21-openjdk-headless@21.0.13.0.9-1.2.el9?arch=x86_64&distro=redhat-9.9&epoch=1',
    });
    expect(report.findings[5]).toMatchObject({
      packageName: 'com.google.guava:guava',
      installedVersion: '33.6.0-jre',
      fixedVersion: '33.7.2',
      packagePurl: 'pkg:maven/com.google.guava/guava@33.6.0-jre',
    });
    expect(report.catalog[0]).toMatchObject({
      id: 'CVE-2026-114938',
      primaryLink: 'https://avd.aquasec.com/nvd/cve-2026-114938',
      publishedAt: new Date('2026-11-17T22:18:23Z'),
      lastModifiedAt: new Date('2026-11-24T18:23:19Z'),
    });
  });

  it('drops package URLs that are not purls', () => {
    const item = loadReport('keycloak-ecr') as unknown as {
      report: { vulnerabilities: { packagePURL?: string }[] };
    };
    const [first] = item.report.vulnerabilities;
    if (first) first.packagePURL = 'javascript:alert(1)';
    const result = parseTrivyReport(item, 'vulnerabilityreports');
    expect(result.ok && result.report.findings[0]?.packagePurl).toBeNull();
  });

  it('keeps ReplicaSet as reported (no owner resolution)', () => {
    const result = parseTrivyReport(loadReport('payments-worker'), 'vulnerabilityreports');
    expect(result.ok && result.report.resourceKind).toBe('ReplicaSet');
  });

  it('stores cluster-scoped reports with an empty namespace', () => {
    const result = parseTrivyReport(loadReport('cluster-node'), 'clustervulnerabilityreports');
    expect(result.ok && result.report).toMatchObject({ scope: 'CLUSTER', namespace: '' });
  });

  it('tolerates unknown fields and missing optional fields', () => {
    const result = parseTrivyReport(loadReport('legacy-minimal'), 'vulnerabilityreports');
    if (!result.ok) throw new Error(result.issues.join());
    expect(result.report.osFamily).toBeNull();
    expect(result.report.image.registry).toBe('');
    expect(result.report.findings[1]).toMatchObject({ score: null, fixedVersion: null });
  });

  it('drops non-http(s) links and keeps text as data', () => {
    const result = parseTrivyReport(loadReport('legacy-minimal'), 'vulnerabilityreports');
    if (!result.ok) throw new Error('unexpected');
    const entry = result.report.catalog.find((item) => item.id === 'CVE-2099-0007');
    expect(entry?.primaryLink).toBeNull();
    expect(entry?.title).toBe('<script>alert(1)</script>');
  });

  it('maps unrecognized severities to UNKNOWN and counts them', () => {
    const result = parseTrivyReport(loadReport('shop-frontend'), 'vulnerabilityreports');
    if (!result.ok) throw new Error('unexpected');
    expect(result.report.counts.UNKNOWN).toBe(1);
    expect(result.report.unknownSeverities).toBe(1);
  });

  it('rejects an invalid report but keeps its identity', () => {
    const result = parseTrivyReport(loadReport('invalid-missing-artifact'), 'vulnerabilityreports');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.key).toEqual({ namespace: 'payments', name: 'replicaset-broken-1a2b3c4d5-app' });
    expect(result.issues.join()).toContain('report.artifact');
  });

  it('cannot identify garbage', () => {
    const result = parseTrivyReport({ nope: true }, 'vulnerabilityreports');
    expect(result.ok).toBe(false);
    expect(!result.ok && result.key).toBeUndefined();
  });

  it('produces a stable content hash', () => {
    const a = parseTrivyReport(loadReport('payments-api'), 'vulnerabilityreports');
    const b = parseTrivyReport(loadReport('payments-api'), 'vulnerabilityreports');
    const changed = loadReport('payments-api');
    (changed['report'] as { updateTimestamp: string }).updateTimestamp = '2026-11-21T00:00:00Z';
    const c = parseTrivyReport(changed, 'vulnerabilityreports');
    expect(a.ok && b.ok && a.report.contentHash === b.report.contentHash).toBe(true);
    expect(a.ok && c.ok && a.report.contentHash !== c.report.contentHash).toBe(true);
  });
});

describe('helpers', () => {
  it('normalizeSeverity', () => {
    expect(normalizeSeverity('critical')).toEqual({ severity: 'CRITICAL', recognized: true });
    expect(normalizeSeverity(undefined)).toEqual({ severity: 'UNKNOWN', recognized: false });
  });

  it('safeLink', () => {
    expect(safeLink('https://nvd.nist.gov/vuln/detail/CVE-1')).toBe(
      'https://nvd.nist.gov/vuln/detail/CVE-1',
    );
    expect(safeLink('javascript:alert(1)')).toBeNull();
    expect(safeLink('data:text/html,x')).toBeNull();
    expect(safeLink('/relative')).toBeNull();
  });
});

describe('workloadKeyOf', () => {
  it('drops the pod-template-hash of a ReplicaSet', () => {
    expect(workloadKeyOf('ReplicaSet', 'payments-api-7d9f8b6c5')).toBe('payments-api');
    expect(workloadKeyOf('ReplicaSet', 'web-5c6b7d8f9b')).toBe('web');
  });

  it('keeps names that cannot carry a pod-template-hash', () => {
    // Vowels, 0, 1, and 3 never appear in a hash.
    expect(workloadKeyOf('ReplicaSet', 'legacy-5b4c3d2a1')).toBe('legacy-5b4c3d2a1');
    expect(workloadKeyOf('ReplicaSet', 'api-gateway')).toBe('api-gateway');
    expect(workloadKeyOf('Deployment', 'payments-api-7d9f8b6c5')).toBe('payments-api-7d9f8b6c5');
  });

  it('drops the schedule suffix of a CronJob Job', () => {
    expect(workloadKeyOf('Job', 'nightly-backup-29412000')).toBe('nightly-backup');
    expect(workloadKeyOf('Job', 'migrate-v2')).toBe('migrate-v2');
  });
});

describe('repeated entries', () => {
  it('count once when an entry is listed twice verbatim', () => {
    const item = loadReport('payments-api');
    const report = item.report as { vulnerabilities: unknown[] };
    report.vulnerabilities = [...report.vulnerabilities, report.vulnerabilities[0]];
    const parsed = parseTrivyReport(item, 'vulnerabilityreports');
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.findings).toHaveLength(4);
    expect(parsed.report.duplicateFindings).toBe(1);
    expect(parsed.report.counts.CRITICAL).toBe(1);
  });

  it('keep the same vulnerability in two locations as two occurrences', () => {
    const item = loadReport('payments-api');
    const report = item.report as { vulnerabilities: Record<string, unknown>[] };
    const first = report.vulnerabilities[0] ?? {};
    report.vulnerabilities = [...report.vulnerabilities, { ...first, target: 'other-layer' }];
    const parsed = parseTrivyReport(item, 'vulnerabilityreports');
    expect(parsed.ok && parsed.report.findings.length).toBe(5);
  });
});
