import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi, status } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const CONFIG_FIXTURES = ['config-payments-api', 'config-payments-worker', 'config-shop-role'];

describe('Config audit sync (fake Kubernetes API + PostgreSQL)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let clusterId: string;

  const loadAll = () => {
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.configauditreports = CONFIG_FIXTURES.map(loadReport);
    kube.items.clusterconfigauditreports = [loadReport('config-cluster-role')];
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

  it('stores namespaced and cluster-scoped reports page by page, failed checks only', async () => {
    loadAll();
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    expect(outcome?.configAudit).toMatchObject({
      status: 'AVAILABLE',
      error: null,
      counters: { seen: 4, written: 4, deleted: 0, skipped: 0 },
    });
    expect(
      kube.requests.filter((r) => r.resource === 'configauditreports').map((r) => r.limit),
    ).toEqual([2, 2]);
    expect(kube.requests.some((r) => r.resource === 'clusterconfigauditreports')).toBe(true);

    const api = await collector.prisma.configAuditReport.findFirstOrThrow({
      where: { clusterId, name: 'replicaset-payments-api-7d9f8b6c5' },
      include: { checks: true },
    });
    expect(api).toMatchObject({
      scope: 'NAMESPACED',
      resourceKind: 'ReplicaSet',
      workloadKey: 'payments-api',
      highCount: 1,
      mediumCount: 2,
      lowCount: 1,
      failedCount: 4,
      passedCount: 1,
    });
    // The repeated failed check is stored once; passed checks are only counted.
    expect(api.checks.map((check) => check.checkId).sort()).toEqual([
      'KSV001',
      'KSV012',
      'KSV017',
      'KSV021',
    ]);

    const clusterRole = await collector.prisma.configAuditReport.findFirstOrThrow({
      where: { clusterId, name: 'clusterrole-ops-superuser' },
      include: { checks: true },
    });
    expect(clusterRole).toMatchObject({ scope: 'CLUSTER', namespace: '', criticalCount: 1 });
    expect(clusterRole.checks[0]).toMatchObject({ namespace: '', severity: 'CRITICAL' });

    expect(await cluster()).toMatchObject({
      lastSyncStatus: 'SUCCESS',
      configAuditStatus: 'AVAILABLE',
      configAuditError: null,
      configAuditReportCount: 4,
    });
    const run = await collector.prisma.syncRun.findFirstOrThrow({ where: { clusterId } });
    expect(run).toMatchObject({
      configAuditStatus: 'AVAILABLE',
      configAuditReportsSeen: 4,
      configAuditReportsWritten: 4,
    });
  });

  it('does not rewrite unchanged reports and sweeps removed ones', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    const second = await collector.sync.sync(clusterId, 'manual');
    expect(second?.configAudit?.counters).toMatchObject({ seen: 4, written: 0, unchanged: 4 });

    kube.items.configauditreports = [loadReport('config-payments-api')];
    kube.items.clusterconfigauditreports = [];
    const third = await collector.sync.sync(clusterId, 'manual');
    expect(third?.configAudit?.counters).toMatchObject({ seen: 1, deleted: 3 });
    expect(await collector.prisma.configAuditReport.count({ where: { clusterId } })).toBe(1);
    const client = await sqlClient(database.url);
    try {
      const orphans = await client.query(
        `SELECT COUNT(*)::int AS n FROM config_audit_findings f
         WHERE NOT EXISTS (SELECT 1 FROM config_audit_reports r WHERE r.id = f."reportId")`,
      );
      expect(orphans.rows[0]).toEqual({ n: 0 });
    } finally {
      await client.end();
    }
  });

  it('works without the cluster-scoped CRD', async () => {
    loadAll();
    kube.clusterConfigAuditCrdInstalled = false;
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.configAudit).toMatchObject({ status: 'AVAILABLE', counters: { seen: 3 } });
  });

  it('marks config audit unavailable on 403 and 404 without failing the sync', async () => {
    loadAll();
    kube.configAuditForbidden = true;
    const forbidden = await collector.sync.sync(clusterId, 'manual');
    expect(forbidden).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    expect(forbidden?.configAudit?.status).toBe('UNAVAILABLE');
    expect(forbidden?.configAudit?.error).toMatch(/forbidden.*RBAC/i);
    expect(await cluster()).toMatchObject({
      lastSyncStatus: 'SUCCESS',
      configAuditStatus: 'UNAVAILABLE',
    });

    kube.configAuditForbidden = false;
    kube.configAuditCrdInstalled = false;
    const missing = await collector.sync.sync(clusterId, 'manual');
    expect(missing?.configAudit).toMatchObject({ status: 'UNAVAILABLE' });
    expect(missing?.configAudit?.error).toMatch(/not found/);
    expect(
      collector.metrics.registry.getSingleMetric('vulnfleet_config_audit_syncs_total'),
    ).toBeDefined();
  });

  it('keeps the previous reports when the listing fails, and the sync still succeeds', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    kube.configAuditAlways = status(500, 'etcdserver: request timed out');
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.status).toBe('SUCCESS');
    expect(outcome?.configAudit?.status).toBe('FAILED');
    expect(await collector.prisma.configAuditReport.count({ where: { clusterId } })).toBe(4);
    const state = await cluster();
    expect(state).toMatchObject({ configAuditStatus: 'FAILED', configAuditReportCount: 4 });
    expect(state.configAuditError).toMatch(/HTTP 500/);
  });

  it('skips invalid reports without sweeping them', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    kube.items.configauditreports = [
      ...CONFIG_FIXTURES.map(loadReport),
      loadReport('config-invalid-missing-timestamp'),
    ];
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.configAudit).toMatchObject({ status: 'AVAILABLE', counters: { skipped: 1 } });
    expect(outcome?.configAudit?.error).toMatch(/1 config audit report\(s\) skipped/);
    expect(await collector.prisma.configAuditReport.count({ where: { clusterId } })).toBe(4);
  });

  it('supersedes older revisions and leaves excluded namespaces out', async () => {
    loadAll();
    const older = loadReport('config-payments-api');
    older.metadata.name = 'replicaset-payments-api-6c8d7f9b4';
    (older.metadata.labels as Record<string, string>)['trivy-operator.resource.name'] =
      'payments-api-6c8d7f9b4';
    (older as unknown as { report: { updateTimestamp: string } }).report.updateTimestamp =
      '2026-12-01T00:00:00Z';
    kube.items.configauditreports.push(older);
    await collector.prisma.namespaceExclusion.create({
      data: { id: crypto.randomUUID(), clusterId, namespace: 'shop' },
    });
    await collector.sync.sync(clusterId, 'manual');
    const rows = await collector.prisma.configAuditReport.findMany({
      where: { clusterId },
      select: { name: true, superseded: true, excluded: true },
    });
    expect(rows.find((r) => r.name === older.metadata.name)).toMatchObject({ superseded: true });
    expect(rows.find((r) => r.name === 'role-shop-admin')).toMatchObject({ excluded: true });
    // Cluster-scoped reports are never excluded.
    expect(rows.find((r) => r.name === 'clusterrole-ops-superuser')).toMatchObject({
      excluded: false,
    });
    expect((await cluster()).configAuditReportCount).toBe(3);
  });

  it('lists nothing when config audit is disabled', async () => {
    const off = await createTestCollector(database.url, { CONFIG_AUDIT_ENABLED: 'false' });
    try {
      loadAll();
      const outcome = await off.sync.sync(clusterId, 'manual');
      expect(outcome?.status).toBe('SUCCESS');
      expect(outcome?.configAudit).toBeUndefined();
      expect(kube.requests.some((r) => r.resource.includes('configaudit'))).toBe(false);
      expect((await cluster()).configAuditStatus).toBeNull();
    } finally {
      await off.close();
    }
  });
});
