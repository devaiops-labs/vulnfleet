import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { countEverySeverity, createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi, status } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

describe('cluster sync (fake Kubernetes API + PostgreSQL)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let clusterId: string;

  const reportCount = () => collector.prisma.vulnerabilityReport.count({ where: { clusterId } });
  const loadAll = () => {
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.clustervulnerabilityreports = [loadReport('cluster-node')];
  };

  beforeAll(async () => {
    database = await createTestDatabase();
    await countEverySeverity(database.url);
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

  it('stores reports, findings, catalog, images, and status on the first sync', async () => {
    loadAll();
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    // 5 namespaced reports with page size 2 => 3 pages, plus 1 cluster-scoped page.
    expect(outcome?.counters).toMatchObject({
      pages: 4,
      reportsSeen: 6,
      reportsWritten: 6,
      reportsDeleted: 0,
    });
    expect(kube.requests.every((request) => request.authorization === `Bearer ${FAKE_TOKEN}`)).toBe(
      true,
    );
    expect(
      kube.requests.filter((r) => r.resource === 'vulnerabilityreports').map((r) => r.limit),
    ).toEqual([2, 2, 2]);

    expect(await reportCount()).toBe(6);
    const findings = await collector.prisma.finding.count({ where: { clusterId } });
    expect(findings).toBe(4 + 2 + 3 + 0 + 2 + 1);
    // Same image in two reports is stored once.
    const images = await collector.prisma.image.findMany({
      where: { repository: 'acme/payments-api' },
    });
    expect(images).toHaveLength(1);
    // The catalog keeps one row per CVE.
    expect(await collector.prisma.vulnerability.count({ where: { id: 'CVE-2099-0001' } })).toBe(1);

    const clusterScoped = await collector.prisma.vulnerabilityReport.findFirstOrThrow({
      where: { clusterId, scope: 'CLUSTER' },
    });
    expect(clusterScoped.namespace).toBe('');

    const cluster = await collector.prisma.cluster.findUniqueOrThrow({ where: { id: clusterId } });
    expect(cluster).toMatchObject({
      lastSyncStatus: 'SUCCESS',
      lastSyncError: null,
      reportCount: 6,
      findingCount: findings,
    });
    expect(cluster.lastSuccessfulSyncAt).not.toBeNull();
    expect(cluster.lastSyncDurationMs).not.toBeNull();

    const stats = await collector.prisma.dailyNamespaceStat.findMany({
      where: { clusterId },
      orderBy: { namespace: 'asc' },
    });
    expect(stats.map((row) => row.namespace)).toEqual(['', 'legacy', 'payments', 'shop']);
    const payments = stats.find((row) => row.namespace === 'payments');
    expect(payments).toMatchObject({
      reports: 2,
      occurrences: 6,
      criticalCount: 2,
      uniqueVulnerabilities: 4,
    });
    const cves = await collector.prisma.dailyNamespaceVulnerability.count({
      where: { clusterId, namespace: 'payments' },
    });
    expect(cves).toBe(4);
  });

  it('is idempotent: an unchanged cluster rewrites nothing', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    const before = await collector.prisma.finding.findMany({
      where: { clusterId },
      select: { id: true },
    });
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.counters).toMatchObject({
      reportsWritten: 0,
      reportsUnchanged: 6,
      reportsDeleted: 0,
      findingsWritten: 0,
    });
    const after = await collector.prisma.finding.findMany({
      where: { clusterId },
      select: { id: true },
    });
    expect(after).toEqual(before);
  });

  it('rewrites a report whose content changed', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    const changed = loadReport('payments-api');
    (changed['report'] as { vulnerabilities: unknown[] }).vulnerabilities.pop();
    kube.items.vulnerabilityreports[0] = changed;
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.counters).toMatchObject({ reportsWritten: 1, reportsUnchanged: 5 });
    const report = await collector.prisma.vulnerabilityReport.findFirstOrThrow({
      where: { clusterId, name: 'replicaset-payments-api-7d9f8b6c5-api' },
    });
    expect(report.findingCount).toBe(3);
    expect(await collector.prisma.finding.count({ where: { reportId: report.id } })).toBe(3);
  });

  it('removes reports that disappeared after a complete listing', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    kube.items.vulnerabilityreports.splice(0, 1);
    kube.items.clustervulnerabilityreports = [];
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome).toMatchObject({ status: 'SUCCESS' });
    expect(outcome?.counters.reportsDeleted).toBe(2);
    expect(await reportCount()).toBe(4);
  });

  it.each([
    ['401', status(401, 'Unauthorized'), /HTTP 401/],
    [
      '403',
      status(403, 'vulnerabilityreports is forbidden'),
      /HTTP 403: vulnerabilityreports is forbidden/,
    ],
    ['500 after retries', status(500, 'etcd unavailable'), /HTTP 500/],
  ])('deletes nothing on %s', async (_label, answer, message) => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    kube.items.vulnerabilityreports = [];
    kube.always = answer;
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('FAILED');
    expect(outcome?.errorMessage).toMatch(message);
    expect(await reportCount()).toBe(6);
    const cluster = await collector.prisma.cluster.findUniqueOrThrow({ where: { id: clusterId } });
    expect(cluster.lastSyncStatus).toBe('FAILED');
    expect(cluster.lastSyncError).toMatch(message);
    expect(cluster.lastSuccessfulSyncAt).not.toBeNull();
  });

  it('retries transient errors with backoff', async () => {
    loadAll();
    kube.queue.push(status(503, 'busy'), status(503, 'busy'));
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('SUCCESS');
  });

  it('deletes nothing when pagination is interrupted', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    kube.items.vulnerabilityreports = kube.items.vulnerabilityreports.slice(0, 3);
    kube.continueFailures = [
      status(403, 'forbidden'),
      status(403, 'forbidden'),
      status(403, 'forbidden'),
    ];
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('FAILED');
    expect(await reportCount()).toBe(6);
  });

  it('deletes nothing on a timeout', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    kube.items.vulnerabilityreports = [];
    kube.always = { status: 200, body: { items: [] }, delayMs: 2_500 };
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('FAILED');
    expect(outcome?.errorMessage).toMatch(/timed out/i);
    expect(await reportCount()).toBe(6);
  }, 20_000);

  it('restarts the listing once when the continue token expires (410)', async () => {
    loadAll();
    kube.continueFailures = [status(410, 'The provided continue parameter is too old')];
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('SUCCESS');
    expect(await reportCount()).toBe(6);
  });

  it('fails without deleting when the continue token expires twice', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    kube.items.vulnerabilityreports.splice(0, 1);
    kube.continueFailures = [status(410, 'expired'), status(410, 'expired')];
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('FAILED');
    expect(await reportCount()).toBe(6);
  });

  it('skips invalid reports, marks the sync PARTIAL, and keeps their stored version', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    // The stored payments-api report becomes invalid in the cluster.
    const broken = loadReport('payments-api');
    delete (broken['report'] as Record<string, unknown>)['artifact'];
    kube.items.vulnerabilityreports[0] = broken;
    kube.items.vulnerabilityreports.push(loadReport('invalid-missing-artifact'));
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('PARTIAL');
    expect(outcome?.counters).toMatchObject({ reportsSkipped: 2, reportsDeleted: 0 });
    expect(outcome?.errorMessage).toMatch(/2 report\(s\) skipped/);
    expect(await reportCount()).toBe(6);
    expect(collector.logger.lines.some((line) => line.includes('Invalid report skipped'))).toBe(
      true,
    );
  });

  it('does not delete anything when an invalid item cannot be identified', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'schedule');
    kube.items.vulnerabilityreports = [{ garbage: true }];
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('PARTIAL');
    expect(outcome?.counters.reportsDeleted).toBe(0);
    expect(await reportCount()).toBe(6);
  });

  it('treats a missing ClusterVulnerabilityReport CRD as normal', async () => {
    loadAll();
    kube.clusterCrdInstalled = false;
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('SUCCESS');
    expect(await reportCount()).toBe(5);
  });

  it('fails clearly when the VulnerabilityReport CRD is missing', async () => {
    kube.namespacedCrdInstalled = false;
    const outcome = await collector.sync.sync(clusterId, 'schedule');
    expect(outcome?.status).toBe('FAILED');
    expect(outcome?.errorMessage).toMatch(/is the Trivy Operator installed/);
  });

  it('never disables TLS verification: an unknown CA fails', async () => {
    const otherId = await collector.addCluster({
      name: 'wrong-ca',
      apiUrl: kube.url,
      token: FAKE_TOKEN,
      caFile: 'other-ca.crt',
    });
    loadAll();
    const outcome = await collector.sync.sync(otherId, 'schedule');
    expect(outcome?.status).toBe('FAILED');
    expect(outcome?.errorMessage).toMatch(/TLS/);
    expect(kube.requests).toHaveLength(0);
  });

  it('blocks loopback cluster URLs unless allowed (development only)', async () => {
    const strict = await createTestCollector(database.url, { CLUSTER_URL_ALLOW_LOOPBACK: 'false' });
    try {
      const outcome = await strict.sync.sync(clusterId, 'schedule');
      expect(outcome?.status).toBe('FAILED');
      expect(outcome?.errorMessage).toMatch(/not allowed/);
      expect(kube.requests).toHaveLength(0);
    } finally {
      await strict.close();
    }
  });

  it('never writes the token to the database in clear text, to errors, or to logs', async () => {
    loadAll();
    kube.always = status(401, 'Unauthorized');
    await collector.sync.sync(clusterId, 'schedule');
    const tables = await collector.prisma.$queryRaw<{ dump: string }[]>`
      SELECT row_to_json(t)::text AS dump FROM (
        SELECT c.*, encode(c."tokenCiphertext", 'escape') AS raw FROM clusters c) t
      UNION ALL SELECT row_to_json(s)::text FROM sync_runs s`;
    for (const row of tables) expect(row.dump).not.toContain(FAKE_TOKEN);
    for (const line of collector.logger.lines) expect(line).not.toContain(FAKE_TOKEN);
  });

  it('records each run', async () => {
    loadAll();
    await collector.sync.sync(clusterId, 'manual');
    kube.always = status(403, 'forbidden');
    await collector.sync.sync(clusterId, 'schedule');
    const runs = await collector.prisma.syncRun.findMany({
      where: { clusterId },
      orderBy: { startedAt: 'asc' },
    });
    expect(runs.map((run) => [run.trigger, run.status])).toEqual([
      ['manual', 'SUCCESS'],
      ['schedule', 'FAILED'],
    ]);
  });
});
