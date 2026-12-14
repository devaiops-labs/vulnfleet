import { describe, expect, it } from 'vitest';
import {
  MAX_MATCH_LENGTH,
  maskSecretMatch,
  parseExposedSecretReport,
  SECRET_MASK,
} from '../../src/sync/exposed-secret-report.js';
import { loadReport } from '../helpers/fixtures.js';

const SENTINEL = 'vf-test-sentinel-0123456789abcdef';

describe('maskSecretMatch', () => {
  it('keeps a line Trivy already masked', () => {
    expect(maskSecretMatch('AWS_ACCESS_KEY_ID=********************')).toBe(
      'AWS_ACCESS_KEY_ID=********************',
    );
  });

  it('masks everything after the first "=" or ":" when Trivy did not', () => {
    expect(maskSecretMatch(`password = ${SENTINEL}`)).toBe(`password =${SECRET_MASK}`);
    expect(maskSecretMatch(`token: ${SENTINEL}`)).toBe(`token:${SECRET_MASK}`);
  });

  it('masks the whole line when there is no separator and no Trivy mask', () => {
    expect(maskSecretMatch(SENTINEL)).toBe(SECRET_MASK);
    expect(maskSecretMatch('')).toBe(SECRET_MASK);
    expect(maskSecretMatch(null)).toBe(SECRET_MASK);
  });

  it('also masks key material that a partial Trivy mask left visible', () => {
    const masked = maskSecretMatch(`key=****** extra ${SENTINEL}0a1b2c3d`);
    expect(masked).not.toContain('0123456789abcdef');
    expect(masked).toContain(SECRET_MASK);
    // Plain words and short numbers are not key material.
    expect(maskSecretMatch('url=******** region us-east-1')).toBe('url=******** region us-east-1');
  });

  it('removes control characters and bounds the length', () => {
    const cleaned = maskSecretMatch('a=****\u0000\u001b[31m b');
    const codes = Array.from({ length: cleaned.length }, (_, i) => cleaned.charCodeAt(i));
    expect(codes.every((code) => code > 0x1f)).toBe(true);
    const long = maskSecretMatch(`x=****${' word'.repeat(1_000)}`);
    expect(long.length).toBeLessThanOrEqual(MAX_MATCH_LENGTH);
    expect(long.endsWith('…')).toBe(true);
  });
});

describe('parseExposedSecretReport', () => {
  it('normalizes a report: workload, image, scanner, counts, and masked secrets', () => {
    const parsed = parseExposedSecretReport(loadReport('secret-payments-api'));
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const report = parsed.report;
    expect(report).toMatchObject({
      namespace: 'payments',
      resourceKind: 'ReplicaSet',
      resourceName: 'payments-api-7d9f8b6c5',
      workloadKey: 'payments-api',
      containerName: 'api',
      image: { registry: 'registry.example.com', repository: 'acme/payments-api', tag: '1.4.2' },
      scannerName: 'Trivy',
      scannerVersion: '0.69.3',
      counts: { CRITICAL: 2, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      duplicateSecrets: 1,
      droppedSecrets: 0,
    });
    expect(report.secrets).toHaveLength(3);
    expect(report.secrets[0]).toEqual({
      ruleId: 'aws-access-key-id',
      title: 'AWS Access Key ID',
      category: 'AWS',
      severity: 'CRITICAL',
      target: '/app/config/settings.env',
      match: 'AWS_ACCESS_KEY_ID=********************',
    });
  });

  it('never keeps an unmasked secret value', () => {
    const parsed = parseExposedSecretReport(loadReport('secret-shop-frontend'));
    if (!parsed.ok) throw new Error('fixture must parse');
    expect(JSON.stringify(parsed.report.secrets)).not.toContain(SENTINEL);
    expect(parsed.report.secrets[0]?.match).toBe(`password =${SECRET_MASK}`);
  });

  it('stores unknown severities as UNKNOWN and counts them', () => {
    const report = loadReport('secret-shop-frontend') as unknown as {
      report: { secrets: { severity: string }[] };
    };
    report.report.secrets[0] = { ...report.report.secrets[0], severity: 'SEVERE' };
    const parsed = parseExposedSecretReport(report);
    if (!parsed.ok) throw new Error('fixture must parse');
    expect(parsed.report.unknownSeverities).toBe(1);
    expect(parsed.report.counts.UNKNOWN).toBe(1);
  });

  it('accepts a report without secrets and changes the content hash with the content', () => {
    const clean = parseExposedSecretReport(loadReport('secret-payments-worker'));
    if (!clean.ok) throw new Error('fixture must parse');
    expect(clean.report.secrets).toEqual([]);
    const api = parseExposedSecretReport(loadReport('secret-payments-api'));
    if (!api.ok) throw new Error('fixture must parse');
    expect(api.report.contentHash).not.toBe(clean.report.contentHash);
  });

  it('rejects an invalid report with issues that carry no value', () => {
    const parsed = parseExposedSecretReport(loadReport('secret-invalid-missing-artifact'));
    expect(parsed.ok).toBe(false);
    if (parsed.ok) return;
    expect(parsed.key).toEqual({ namespace: 'payments', name: 'replicaset-broken-1a2b3c4d5-app' });
    expect(parsed.issues.join(' ')).toMatch(/report\.artifact/);
    expect(parsed.issues.join(' ')).not.toContain(SENTINEL);
  });
});
