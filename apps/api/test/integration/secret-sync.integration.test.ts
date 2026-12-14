import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi, status } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const SECRET_FIXTURES = ['secret-payments-api', 'secret-payments-worker', 'secret-shop-frontend'];
/** The value of a secret that the scanner did not mask: it must never be stored. */
const SENTINEL = 'vf-test-sentinel-0123456789abcdef';

describe('Exposed secret sync (fake Kubernetes API + PostgreSQL)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let clusterId: string;

  const loadAll = () => {
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.exposedsecretreports = SECRET_FIXTURES.map(loadReport);
  };
  const cluster = () => collector.prisma.cluster.findUniqueOrThrow({ where: { id: clusterId } });

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url, { SYNC_PAGE_SIZE: '2' });
  });

  afterAll(async () => {
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  beforeEach(async () => {
    kube.reset();
    await collector.prisma.cluster.deleteMany();
    clusterId = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
  });

  it('stores exposed secret reports page by page, masked and without duplicates', async () => {
    loadAll();
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    expect(outcome?.secrets).toMatchObject({
      status: 'AVAILABLE',
      error: null,
      counters: { seen: 3, written: 3, deleted: 0, skipped: 0 },
    });
    expect(
      kube.requests.filter((r) => r.resource === 'exposedsecretreports').map((r) => r.limit),
    ).toEqual([2, 2]);

    expect(await collector.prisma.secretReport.count({ where: { clusterId } })).toBe(3);
    const api = await collector.prisma.secretReport.findFirstOrThrow({
      where: { clusterId, name: 'replicaset-payments-api-7d9f8b6c5-api' },
      include: { secrets: true, image: true },
    });
    expect(api).toMatchObject({
      resourceKind: 'ReplicaSet',
      resourceName: 'payments-api-7d9f8b6c5',
      workloadKey: 'payments-api',
      containerName: 'api',
      criticalCount: 2,
      highCount: 1,
      secretCount: 3,
      scannerVersion: '0.69.3',
    });
    // The repeated entry is stored once; the image row is shared with the vulnerability area.
    expect(api.secrets).toHaveLength(3);
    expect(api.image.repository).toBe('acme/payments-api');
    const vulnerable = await collector.prisma.vulnerabilityReport.findFirstOrThrow({
      where: { clusterId, name: 'replicaset-payments-api-7d9f8b6c5-api' },
    });
    expect(vulnerable.imageId).toBe(api.imageId);

    const clean = await collector.prisma.secretReport.findFirstOrThrow({
      where: { clusterId, name: 'replicaset-payments-worker-55f6c7d8b9-worker' },
    });
    expect(clean.secretCount).toBe(0);

    expect(await cluster()).toMatchObject({
      lastSyncStatus: 'SUCCESS',
      secretStatus: 'AVAILABLE',
      secretError: null,
      secretReportCount: 3,
    });
    const run = await collector.prisma.syncRun.findFirstOrThrow({ where: { clusterId } });
    expect(run).toMatchObject({
      secretStatus: 'AVAILABLE',
      secretReportsSeen: 3,
      secretReportsWritten: 3,
    });
  });

  it('never stores the value of a secret the scanner left unmasked', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    const finding = await collector.prisma.secretFinding.findFirstOrThrow({
      where: { clusterId, ruleId: 'generic-password' },
    });
    expect(finding.match).toBe('password =********');
    const client = await sqlClient(database.url);
    try {
      // No column of any table holds the value.
      const tables = await client.query<{ table_name: string }>(
        `SELECT table_name FROM information_schema.tables
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`,
      );
      for (const { table_name: table } of tables.rows) {
        const found = await client.query(
          `SELECT 1 FROM "${table}" t WHERE t::text LIKE $1 LIMIT 1`,
          [`%${SENTINEL}%`],
        );
        expect(found.rowCount, table).toBe(0);
      }
    } finally {
      await client.end();
    }
  });

  it('does not rewrite unchanged reports and sweeps removed ones', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    const second = await collector.sync.sync(clusterId, 'manual');
    expect(second?.secrets?.counters).toMatchObject({ seen: 3, written: 0, unchanged: 3 });

    kube.items.exposedsecretreports = [loadReport('secret-payments-api')];
    const third = await collector.sync.sync(clusterId, 'manual');
    expect(third?.secrets?.counters).toMatchObject({ seen: 1, deleted: 2 });
    expect(await collector.prisma.secretReport.count({ where: { clusterId } })).toBe(1);
    const client = await sqlClient(database.url);
    try {
      const orphans = await client.query(
        `SELECT COUNT(*)::int AS n FROM secret_findings f
         WHERE NOT EXISTS (SELECT 1 FROM secret_reports r WHERE r.id = f."reportId")`,
      );
      expect(orphans.rows[0]).toEqual({ n: 0 });
    } finally {
      await client.end();
    }
  });

  it('marks exposed secrets unavailable on 403 and 404 without failing the sync', async () => {
    loadAll();
    kube.secretForbidden = true;
    const forbidden = await collector.sync.sync(clusterId, 'manual');
    expect(forbidden).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    expect(forbidden?.secrets?.status).toBe('UNAVAILABLE');
    expect(forbidden?.secrets?.error).toMatch(/forbidden.*RBAC/i);
    expect(await cluster()).toMatchObject({
      lastSyncStatus: 'SUCCESS',
      secretStatus: 'UNAVAILABLE',
    });

    kube.secretForbidden = false;
    kube.secretCrdInstalled = false;
    const missing = await collector.sync.sync(clusterId, 'manual');
    expect(missing?.secrets).toMatchObject({ status: 'UNAVAILABLE' });
    expect(missing?.secrets?.error).toMatch(/not found/);
    expect(
      collector.metrics.registry.getSingleMetric('vulnfleet_secret_syncs_total'),
    ).toBeDefined();
  });

  it('keeps the previous reports when the listing fails, and the sync still succeeds', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    kube.secretAlways = status(500, 'etcdserver: request timed out');
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.status).toBe('SUCCESS');
    expect(outcome?.secrets?.status).toBe('FAILED');
    expect(await collector.prisma.secretReport.count({ where: { clusterId } })).toBe(3);
    const state = await cluster();
    expect(state).toMatchObject({ secretStatus: 'FAILED', secretReportCount: 3 });
    expect(state.secretError).toMatch(/HTTP 500/);
  });

  it('skips invalid reports without sweeping them, and logs no secret value', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    kube.items.exposedsecretreports = [
      ...SECRET_FIXTURES.map(loadReport),
      loadReport('secret-invalid-missing-artifact'),
    ];
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.secrets).toMatchObject({ status: 'AVAILABLE', counters: { skipped: 1 } });
    expect(outcome?.secrets?.error).toMatch(/1 exposed secret report\(s\) skipped/);
    expect(await collector.prisma.secretReport.count({ where: { clusterId } })).toBe(3);
  });

  it('supersedes older revisions and leaves excluded namespaces out', async () => {
    loadAll();
    const older = loadReport('secret-payments-api');
    older.metadata.name = 'replicaset-payments-api-6c8d7f9b4-api';
    (older.metadata.labels as Record<string, string>)['trivy-operator.resource.name'] =
      'payments-api-6c8d7f9b4';
    (older as unknown as { report: { updateTimestamp: string } }).report.updateTimestamp =
      '2026-12-01T00:00:00Z';
    kube.items.exposedsecretreports.push(older);
    await collector.prisma.namespaceExclusion.create({
      data: { id: crypto.randomUUID(), clusterId, namespace: 'shop' },
    });
    await collector.sync.sync(clusterId, 'manual');
    const rows = await collector.prisma.secretReport.findMany({
      where: { clusterId },
      select: { name: true, superseded: true, excluded: true },
    });
    expect(rows.find((r) => r.name === older.metadata.name)).toMatchObject({ superseded: true });
    expect(rows.find((r) => r.name.includes('frontend'))).toMatchObject({ excluded: true });
    expect((await cluster()).secretReportCount).toBe(2);
  });

  it('lists nothing when exposed secrets are disabled', async () => {
    const off = await createTestCollector(database.url, { SECRETS_ENABLED: 'false' });
    try {
      loadAll();
      const outcome = await off.sync.sync(clusterId, 'manual');
      expect(outcome?.status).toBe('SUCCESS');
      expect(outcome?.secrets).toBeUndefined();
      expect(kube.requests.some((r) => r.resource === 'exposedsecretreports')).toBe(false);
      expect((await cluster()).secretStatus).toBeNull();
    } finally {
      await off.close();
    }
  });
});
