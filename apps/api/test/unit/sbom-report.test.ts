import { describe, expect, it } from 'vitest';
import {
  imageKeyOf,
  licensesOf,
  MAX_SBOM_COMPONENTS,
  parseSbomReport,
} from '../../src/sync/sbom-report.js';
import { loadReport } from '../helpers/fixtures.js';

describe('parseSbomReport', () => {
  it('normalizes a SbomReport: workload, image, OS, components, licenses, and purl types', () => {
    const parsed = parseSbomReport(loadReport('sbom-payments-api'), 'sbomreports');
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const report = parsed.report;
    expect(report).toMatchObject({
      scope: 'NAMESPACED',
      namespace: 'payments',
      resourceKind: 'ReplicaSet',
      resourceName: 'payments-api-7d9f8b6c5',
      workloadKey: 'payments-api',
      containerName: 'api',
      image: { registry: 'registry.example.com', repository: 'acme/payments-api', tag: '1.4.2' },
      specVersion: '1.5',
      osFamily: 'alpine',
      osName: '3.20.1',
      scannerName: 'Trivy',
      scannerVersion: '0.69.3',
      dependencyCount: 2,
    });
    expect(report.imageKey).toBe(report.image.digest);
    // The repeated entry is one component; the nameless one is dropped.
    expect(report.components).toHaveLength(7);
    expect(report.droppedComponents).toBe(1);
    const byName = new Map(report.components.map((c) => [c.name, c]));
    expect(byName.get('libexample')).toMatchObject({
      type: 'library',
      version: '1.0.0',
      ecosystem: 'apk',
      licenses: ['MIT'],
    });
    expect(byName.get('jackson-core')).toMatchObject({
      group: 'org.example',
      ecosystem: 'maven',
      licenses: ['Apache-2.0 OR MIT'],
    });
    expect(byName.get('openssl-synthetic')?.licenses).toEqual(['OpenSSL License']);
    expect(byName.get('utils')).toMatchObject({ group: '@acme', ecosystem: 'npm', licenses: [] });
    expect(byName.get('payments-api')).toMatchObject({ purl: null, ecosystem: '' });
    expect(JSON.parse(report.bomJson)).toMatchObject({ bomFormat: 'CycloneDX' });
  });

  it('gives the same BOM hash to two workloads of one image, and different report hashes', () => {
    const api = parseSbomReport(loadReport('sbom-payments-api'), 'sbomreports');
    const worker = parseSbomReport(loadReport('sbom-payments-worker'), 'sbomreports');
    if (!api.ok || !worker.ok) throw new Error('fixtures must parse');
    expect(api.report.bomHash).toBe(worker.report.bomHash);
    expect(api.report.contentHash).not.toBe(worker.report.contentHash);
  });

  it('parses ClusterSbomReports as cluster-scoped', () => {
    const parsed = parseSbomReport(loadReport('sbom-cluster-node'), 'clustersbomreports');
    expect(parsed.ok && parsed.report).toMatchObject({ scope: 'CLUSTER', namespace: '' });
  });

  it('rejects a report without a BOM and keeps its identity', () => {
    const parsed = parseSbomReport(loadReport('sbom-invalid-missing-bom'), 'sbomreports');
    expect(parsed).toMatchObject({
      ok: false,
      key: { namespace: 'payments', name: 'replicaset-broken-7d9f8b6c5-app' },
    });
  });

  it('rejects a namespaced report without a namespace', () => {
    const item = loadReport('sbom-payments-api');
    delete item.metadata.namespace;
    expect(parseSbomReport(item, 'sbomreports')).toMatchObject({ ok: false, key: undefined });
  });

  it('keeps at most MAX_SBOM_COMPONENTS components', () => {
    const item = loadReport('sbom-shop-frontend') as unknown as {
      report: { components: { components: unknown[] } };
    };
    item.report.components.components = Array.from({ length: MAX_SBOM_COMPONENTS + 5 }, (_, i) => ({
      type: 'library',
      name: `lib-${String(i)}`,
      version: '1',
    }));
    const parsed = parseSbomReport(item, 'sbomreports');
    expect(parsed.ok && parsed.report.components.length).toBe(MAX_SBOM_COMPONENTS);
    expect(parsed.ok && parsed.report.droppedComponents).toBe(5);
  });
});

describe('imageKeyOf and licensesOf', () => {
  it('keys an image by digest, or by reference without one', () => {
    expect(imageKeyOf({ registry: 'r', repository: 'a/b', tag: '1', digest: 'sha256:x' })).toBe(
      'sha256:x',
    );
    expect(imageKeyOf({ registry: 'r', repository: 'a/b', tag: '1', digest: '' })).toBe(
      'ref:r/a/b:1',
    );
  });

  it('takes the id, else the name, else the expression, without repeats', () => {
    expect(
      licensesOf([
        { license: { id: 'MIT' } },
        { license: { name: 'Custom' } },
        { expression: 'GPL-2.0-only OR MIT' },
        { license: { id: 'MIT' } },
        { license: { id: '  ' } },
      ]),
    ).toEqual(['MIT', 'Custom', 'GPL-2.0-only OR MIT']);
    expect(licensesOf(null)).toEqual([]);
  });
});
