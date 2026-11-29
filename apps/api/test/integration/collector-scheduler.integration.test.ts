import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi, status } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

describe('collector scheduler, locks, and connection tests', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  const healthy = new FakeKubeApi(FAKE_TOKEN);
  const broken = new FakeKubeApi(FAKE_TOKEN);

  beforeAll(async () => {
    database = await createTestDatabase();
    await Promise.all([healthy.start(), broken.start()]);
    collector = await createTestCollector(database.url);
  });

  afterAll(async () => {
    await collector.close();
    await Promise.all([healthy.stop(), broken.stop()]);
    await database.drop();
  });

  beforeEach(async () => {
    healthy.reset();
    broken.reset();
    healthy.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    await collector.prisma.cluster.deleteMany();
  });

  it('syncs every due cluster; a failing cluster does not affect the others', async () => {
    const good = await collector.addCluster({
      name: 'good',
      apiUrl: healthy.url,
      token: FAKE_TOKEN,
    });
    const bad = await collector.addCluster({ name: 'bad', apiUrl: broken.url, token: FAKE_TOKEN });
    broken.always = status(403, 'forbidden');

    await collector.scheduler.tick();
    await collector.scheduler.idle();

    const clusters = await collector.prisma.cluster.findMany({ orderBy: { name: 'asc' } });
    expect(clusters.map((c) => [c.name, c.lastSyncStatus])).toEqual([
      ['bad', 'FAILED'],
      ['good', 'SUCCESS'],
    ]);
    expect(await collector.prisma.vulnerabilityReport.count({ where: { clusterId: good } })).toBe(
      5,
    );
    expect(await collector.prisma.vulnerabilityReport.count({ where: { clusterId: bad } })).toBe(0);
  });

  it('does not sync a cluster again before its interval, unless requested', async () => {
    const id = await collector.addCluster({
      name: 'interval',
      apiUrl: healthy.url,
      token: FAKE_TOKEN,
    });
    await collector.scheduler.tick();
    await collector.scheduler.idle();
    healthy.requests.length = 0;

    await collector.scheduler.tick();
    await collector.scheduler.idle();
    expect(healthy.requests).toHaveLength(0);

    await collector.prisma.cluster.update({ where: { id }, data: { syncRequestedAt: new Date() } });
    await collector.scheduler.tick();
    await collector.scheduler.idle();
    expect(healthy.requests.length).toBeGreaterThan(0);
    const run = await collector.prisma.syncRun.findFirstOrThrow({
      where: { clusterId: id },
      orderBy: { startedAt: 'desc' },
    });
    expect(run.trigger).toBe('manual');
    const cluster = await collector.prisma.cluster.findUniqueOrThrow({ where: { id } });
    expect(cluster.syncRequestedAt).toBeNull();
  });

  it('skips disabled clusters', async () => {
    const id = await collector.addCluster({
      name: 'disabled',
      apiUrl: healthy.url,
      token: FAKE_TOKEN,
    });
    await collector.prisma.cluster.update({ where: { id }, data: { enabled: false } });
    await collector.scheduler.tick();
    await collector.scheduler.idle();
    expect(healthy.requests).toHaveLength(0);
  });

  it('holds a per-cluster advisory lock: a second holder is refused', async () => {
    const id = await collector.addCluster({
      name: 'locked',
      apiUrl: healthy.url,
      token: FAKE_TOKEN,
    });
    let inner: { acquired: boolean } | undefined;
    const outer = await collector.locks.withClusterLock(id, async () => {
      inner = await collector.locks.withClusterLock(id, () => Promise.resolve('never'));
      return 'outer';
    });
    expect(outer).toEqual({ acquired: true, result: 'outer' });
    expect(inner).toEqual({ acquired: false });
    // Released afterwards.
    expect(await collector.locks.withClusterLock(id, () => Promise.resolve(1))).toEqual({
      acquired: true,
      result: 1,
    });
  });

  it('closes runs left RUNNING by a crashed collector', async () => {
    const id = await collector.addCluster({
      name: 'crashed',
      apiUrl: healthy.url,
      token: FAKE_TOKEN,
    });
    await collector.prisma.syncRun.create({
      data: { id: randomUUID(), clusterId: id, trigger: 'schedule', status: 'RUNNING' },
    });
    await collector.sync.sync(id, 'schedule');
    const runs = await collector.prisma.syncRun.findMany({
      where: { clusterId: id },
      orderBy: { startedAt: 'asc' },
    });
    expect(runs.map((run) => [run.status, run.errorMessage])).toEqual([
      ['FAILED', 'Interrupted'],
      ['SUCCESS', null],
    ]);
  });

  it('runs connection tests requested by the api', async () => {
    const good = await collector.addCluster({
      name: 'test-ok',
      apiUrl: healthy.url,
      token: FAKE_TOKEN,
    });
    const bad = await collector.addCluster({
      name: 'test-bad',
      apiUrl: broken.url,
      token: 'wrong-token-0123456789abcdef',
    });
    await collector.prisma.cluster.updateMany({ data: { enabled: false } });
    healthy.clusterCrdInstalled = false;
    const okId = randomUUID();
    const badId = randomUUID();
    await collector.prisma.connectionTest.createMany({
      data: [
        { id: okId, clusterId: good },
        { id: badId, clusterId: bad },
      ],
    });

    await collector.scheduler.tick();
    await collector.scheduler.idle();

    const ok = await collector.prisma.connectionTest.findUniqueOrThrow({ where: { id: okId } });
    expect(ok.status).toBe('SUCCEEDED');
    expect(JSON.stringify(ok.details)).toContain('not installed in this cluster (optional)');
    expect(healthy.requests.every((request) => request.limit === 1)).toBe(true);

    const failed = await collector.prisma.connectionTest.findUniqueOrThrow({
      where: { id: badId },
    });
    expect(failed.status).toBe('FAILED');
    expect(failed.message).toMatch(/HTTP 401/);
    expect(JSON.stringify(failed)).not.toContain('wrong-token');
  });

  it('purges history past its retention', async () => {
    const id = await collector.addCluster({
      name: 'retention',
      apiUrl: healthy.url,
      token: FAKE_TOKEN,
    });
    const old = new Date(Date.now() - 500 * 86_400_000);
    await collector.prisma.dailyNamespaceStat.create({
      data: {
        date: old,
        clusterId: id,
        namespace: 'x',
        reports: 1,
        occurrences: 1,
        criticalCount: 0,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        unknownCount: 1,
        fixableCount: 0,
        uniqueVulnerabilities: 1,
      },
    });
    await collector.prisma.syncRun.create({
      data: {
        id: randomUUID(),
        clusterId: id,
        trigger: 'schedule',
        status: 'SUCCESS',
        startedAt: old,
      },
    });
    await collector.scheduler.runRetention();
    expect(await collector.prisma.dailyNamespaceStat.count({ where: { date: old } })).toBe(0);
    expect(await collector.prisma.syncRun.count({ where: { startedAt: old } })).toBe(0);
  });
});
