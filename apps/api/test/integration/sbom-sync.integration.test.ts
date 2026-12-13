import { gunzipSync } from 'node:zlib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi, status } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const SBOM_FIXTURES = ['sbom-payments-api', 'sbom-payments-worker', 'sbom-shop-frontend'];

describe('SBOM sync (fake Kubernetes API + PostgreSQL)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let clusterId: string;

  const loadAll = () => {
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.clustervulnerabilityreports = [loadReport('cluster-node')];
    kube.items.sbomreports = SBOM_FIXTURES.map(loadReport);
    kube.items.clustersbomreports = [loadReport('sbom-cluster-node')];
  };
  const cluster = () => collector.prisma.cluster.findUniqueOrThrow({ where: { id: clusterId } });

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url, { SYNC_SBOM_PAGE_SIZE: '2' });
  });

  afterAll(async () => {
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  beforeEach(async () => {
    kube.reset();
    await collector.prisma.cluster.deleteMany();
    await collector.prisma.imageSbom.deleteMany();
    clusterId = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
  });

  it('stores SBOM reports with a smaller page and each image SBOM once', async () => {
    loadAll();
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    expect(outcome?.sbom).toMatchObject({
      status: 'AVAILABLE',
      error: null,
      counters: { seen: 4, written: 4, deleted: 0, skipped: 0 },
    });
    // Vulnerability pages are not counted with the SBOM ones.
    expect(outcome?.counters.reportsSeen).toBe(6);
    expect(kube.requests.filter((r) => r.resource === 'sbomreports').map((r) => r.limit)).toEqual([
      2, 2,
    ]);

    expect(await collector.prisma.sbomReport.count({ where: { clusterId } })).toBe(4);
    // payments-api and payments-worker run the same image: one SBOM, one set of components.
    expect(await collector.prisma.imageSbom.count()).toBe(3);
    const shared = await collector.prisma.imageSbom.findFirstOrThrow({
      where: { image: { repository: 'acme/payments-api' } },
      include: { components: true, reports: true },
    });
    expect(shared.reports).toHaveLength(2);
    expect(shared.components).toHaveLength(7);
    expect(shared).toMatchObject({ osFamily: 'alpine', osName: '3.20.1', componentCount: 7 });
    expect(shared.components.find((c) => c.name === 'jackson-core')).toMatchObject({
      group: 'org.example',
      ecosystem: 'maven',
      licenses: ['Apache-2.0 OR MIT'],
    });
    const bom = JSON.parse(gunzipSync(shared.bomGzip).toString('utf8')) as { bomFormat: string };
    expect(bom.bomFormat).toBe('CycloneDX');
    expect(shared.bomBytes).toBeGreaterThan(0);

    const node = await collector.prisma.sbomReport.findFirstOrThrow({
      where: { clusterId, scope: 'CLUSTER' },
    });
    expect(node.namespace).toBe('');

    expect(await cluster()).toMatchObject({
      lastSyncStatus: 'SUCCESS',
      sbomStatus: 'AVAILABLE',
      sbomError: null,
      sbomReportCount: 4,
    });
    const run = await collector.prisma.syncRun.findFirstOrThrow({ where: { clusterId } });
    expect(run).toMatchObject({
      sbomStatus: 'AVAILABLE',
      sbomReportsSeen: 4,
      sbomReportsWritten: 4,
    });
  });

  it('does not rewrite unchanged SBOMs, sweeps removed ones, and drops unused image SBOMs', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    const second = await collector.sync.sync(clusterId, 'manual');
    expect(second?.sbom?.counters).toMatchObject({ seen: 4, written: 0, unchanged: 4 });

    kube.items.sbomreports = [loadReport('sbom-payments-api')];
    const third = await collector.sync.sync(clusterId, 'manual');
    expect(third?.sbom?.counters).toMatchObject({ seen: 2, deleted: 2 });
    // nginx is gone; the payments-api SBOM is still used by one report.
    const images = await collector.prisma.imageSbom.findMany({ include: { image: true } });
    expect(images.map((s) => s.image.repository).sort()).toEqual([
      'acme/payments-api',
      'kube-proxy',
    ]);
    const client = await sqlClient(database.url);
    try {
      const orphans = await client.query(
        `SELECT COUNT(*)::int AS n FROM sbom_components c
         WHERE NOT EXISTS (SELECT 1 FROM image_sboms s WHERE s.id = c."imageSbomId")`,
      );
      expect(orphans.rows[0]).toEqual({ n: 0 });
    } finally {
      await client.end();
    }
  });

  it('replaces the components when the image content changes, keeping one SBOM per digest', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    const changed = loadReport('sbom-payments-api') as unknown as {
      report: { components: { components: { name: string; version: string }[] } };
    };
    changed.report.components.components = [{ name: 'only-one', version: '1.0' }];
    const worker = loadReport('sbom-payments-worker') as unknown as typeof changed;
    worker.report.components.components = changed.report.components.components;
    kube.items.sbomreports = [changed, worker, loadReport('sbom-shop-frontend')];
    await collector.sync.sync(clusterId, 'manual');
    const shared = await collector.prisma.imageSbom.findFirstOrThrow({
      where: { image: { repository: 'acme/payments-api' } },
      include: { components: true },
    });
    expect(shared.components.map((c) => c.name)).toEqual(['only-one']);
    expect(shared.componentCount).toBe(1);
  });

  it('marks SBOM unavailable on 403 and 404 without failing the vulnerability sync', async () => {
    loadAll();
    kube.sbomForbidden = true;
    const forbidden = await collector.sync.sync(clusterId, 'manual');
    expect(forbidden).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    expect(forbidden?.sbom?.status).toBe('UNAVAILABLE');
    expect(forbidden?.sbom?.error).toMatch(/forbidden.*RBAC/i);
    expect(await cluster()).toMatchObject({ lastSyncStatus: 'SUCCESS', sbomStatus: 'UNAVAILABLE' });
    expect(await collector.prisma.vulnerabilityReport.count({ where: { clusterId } })).toBe(6);

    kube.sbomForbidden = false;
    kube.sbomCrdInstalled = false;
    const missing = await collector.sync.sync(clusterId, 'manual');
    expect(missing?.sbom).toMatchObject({ status: 'UNAVAILABLE' });
    expect(missing?.sbom?.error).toMatch(/not found/);
    expect(collector.metrics.registry.getSingleMetric('vulnfleet_sbom_syncs_total')).toBeDefined();
  });

  it('keeps the previous SBOMs when the SBOM listing fails, and the sync still succeeds', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    kube.sbomAlways = status(500, 'etcdserver: request timed out');
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.status).toBe('SUCCESS');
    expect(outcome?.sbom?.status).toBe('FAILED');
    expect(await collector.prisma.sbomReport.count({ where: { clusterId } })).toBe(4);
    const state = await cluster();
    expect(state).toMatchObject({ sbomStatus: 'FAILED', sbomReportCount: 4 });
    expect(state.sbomError).toMatch(/HTTP 500/);
  });

  it('skips invalid SBOM reports without sweeping them', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    kube.items.sbomreports = [
      ...SBOM_FIXTURES.map(loadReport),
      loadReport('sbom-invalid-missing-bom'),
    ];
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.sbom).toMatchObject({ status: 'AVAILABLE', counters: { skipped: 1 } });
    expect(outcome?.sbom?.error).toMatch(/1 SBOM report\(s\) skipped/);
  });

  it('supersedes older revisions and leaves excluded namespaces out', async () => {
    loadAll();
    const older = loadReport('sbom-payments-api');
    older.metadata.name = 'replicaset-payments-api-6c8d7f9b4-api';
    (older.metadata.labels as Record<string, string>)['trivy-operator.resource.name'] =
      'payments-api-6c8d7f9b4';
    (older as unknown as { report: { updateTimestamp: string } }).report.updateTimestamp =
      '2098-01-01T00:00:00Z';
    kube.items.sbomreports.push(older);
    await collector.prisma.namespaceExclusion.create({
      data: { id: crypto.randomUUID(), clusterId, namespace: 'shop' },
    });
    await collector.sync.sync(clusterId, 'manual');
    const rows = await collector.prisma.sbomReport.findMany({
      where: { clusterId },
      select: { name: true, superseded: true, excluded: true },
      orderBy: { name: 'asc' },
    });
    expect(rows.find((r) => r.name === older.metadata.name)).toMatchObject({ superseded: true });
    expect(rows.find((r) => r.name.includes('frontend'))).toMatchObject({ excluded: true });
    expect((await cluster()).sbomReportCount).toBe(3);
  });

  it('lists nothing when SBOM is disabled', async () => {
    const off = await createTestCollector(database.url, { SBOM_ENABLED: 'false' });
    try {
      loadAll();
      const outcome = await off.sync.sync(clusterId, 'manual');
      expect(outcome?.status).toBe('SUCCESS');
      expect(outcome?.sbom).toBeUndefined();
      expect(kube.requests.some((r) => r.resource.includes('sbom'))).toBe(false);
      expect((await cluster()).sbomStatus).toBeNull();
    } finally {
      await off.close();
    }
  });

  it('handles an SBOM close to the etcd object limit', async () => {
    const big = loadReport('sbom-shop-frontend') as unknown as {
      report: { components: { components: unknown[] } };
    };
    big.report.components.components = Array.from({ length: 8_000 }, (_, i) => ({
      'bom-ref': `pkg:npm/big-lib-${String(i)}@1.0.${String(i)}`,
      type: 'library',
      name: `big-lib-${String(i)}`,
      version: `1.0.${String(i)}`,
      purl: `pkg:npm/big-lib-${String(i)}@1.0.${String(i)}`,
      licenses: [{ license: { id: 'MIT' } }],
      properties: [
        {
          name: 'aquasecurity:trivy:FilePath',
          value: `node_modules/big-lib-${String(i)}/package.json`,
        },
      ],
    }));
    expect(JSON.stringify(big).length).toBeGreaterThan(1_000_000);
    kube.items.sbomreports = [big];
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.sbom?.status).toBe('AVAILABLE');
    expect(await collector.prisma.sbomComponent.count()).toBe(8_000);
  });
});
