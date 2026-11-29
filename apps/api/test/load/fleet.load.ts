import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
/* eslint-disable no-console -- a load test reports its measurements on the console */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SYSTEM_ACTOR } from '../../src/auth/principal.js';
import { PrismaService } from '../../src/prisma/prisma.service.js';
import { UsersService } from '../../src/users/users.service.js';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN } from '../helpers/fixtures.js';
import { cveId, syntheticReports, type FleetSize } from './synthetic-fleet.js';

/**
 * Load test: a synthetic fleet is synced through the real collector (fake Kubernetes API),
 * then k6 (official image, through docker) drives the real api with an admin and a user
 * with partial grants. Thresholds live in k6/dashboard.js; results go to test/load/results.
 *
 *   pnpm test:load                                       # smoke: 2 clusters, 100,000 occurrences
 *   LOAD_CLUSTERS=20 LOAD_VUS=30 LOAD_DURATION=60s pnpm test:load   # about 1 million
 *
 * LOAD_DATABASE_URL points the test at an existing, migrated database instead of a
 * disposable one: it is seeded on the first run and reused (not dropped) afterwards,
 * which is handy to EXPLAIN queries against the same data.
 */
const K6_IMAGE =
  'grafana/k6:2.4.0@sha256:d41bb79cd8de5a7ad619b53570e3712633e8bff0937010a5c6c57a4747e7a276';
const number = (name: string, fallback: number) => Number(process.env[name] ?? fallback);
const SIZE: FleetSize = {
  clusters: number('LOAD_CLUSTERS', 2),
  reportsPerCluster: number('LOAD_REPORTS_PER_CLUSTER', 250),
  vulnerabilitiesPerReport: number('LOAD_VULNERABILITIES_PER_REPORT', 200),
  cvePool: number('LOAD_CVE_POOL', 8000),
  imagePool: number('LOAD_IMAGE_POOL', 400),
};
/** Days of trend history copied from today's snapshot (the trend page reads 30). */
const HISTORY_DAYS = number('LOAD_HISTORY_DAYS', 30);
const VUS = number('LOAD_VUS', 10);
const DURATION = process.env['LOAD_DURATION'] ?? '20s';
const P95_MS = number('LOAD_P95_MS', 500);
const PASSWORD = 'load-test-password-1';
const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const RESULTS = fileURLToPath(new URL('./results/', import.meta.url));
const SCRIPTS = fileURLToPath(new URL('./k6/', import.meta.url));

interface SyncSample {
  cluster: string;
  seconds: number;
  reports: number;
  findings: number;
  peakRssMb: number;
}

function run(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
    child.on('error', reject);
    child.on('close', (status) => {
      resolve({ status, stdout, stderr });
    });
  });
}

const rssMb = () => Math.round(process.memoryUsage().rss / 1048576);

describe('load: synthetic fleet through the collector and the api', () => {
  let database: { url: string; drop: () => Promise<void> };
  let reused = false;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  const clusterIds: string[] = [];
  const syncs: SyncSample[] = [];

  beforeAll(async () => {
    mkdirSync(RESULTS, { recursive: true });
    const external = process.env['LOAD_DATABASE_URL'];
    database = external
      ? { url: external, drop: () => Promise.resolve() }
      : await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url, { SYNC_REQUEST_TIMEOUT_MS: '60000' });
  });

  afterAll(async () => {
    // Assigned in beforeAll and the first test; absent only when those failed early.
    await (testApp as TestApp | undefined)?.app.close();
    await (collector as TestCollector | undefined)?.close();
    await kube.stop();
    await (database as typeof database | undefined)?.drop();
  });

  it('syncs the fleet page by page with bounded memory', async () => {
    const existing = await collector.prisma.cluster.findMany({
      where: { name: { startsWith: 'load-' } },
      orderBy: { name: 'asc' },
      select: { id: true },
    });
    if (existing.length === SIZE.clusters) {
      // Reusing a seeded LOAD_DATABASE_URL.
      reused = true;
      clusterIds.push(...existing.map((cluster) => cluster.id));
      return;
    }
    const baseline = rssMb();
    for (let cluster = 0; cluster < SIZE.clusters; cluster += 1) {
      const name = `load-${String(cluster).padStart(2, '0')}`;
      kube.reset();
      kube.items.vulnerabilityreports = syntheticReports(SIZE, cluster);
      const id = await collector.addCluster({ name, apiUrl: kube.url, token: FAKE_TOKEN });
      clusterIds.push(id);
      let peak = rssMb();
      const sampler = setInterval(() => (peak = Math.max(peak, rssMb())), 100);
      const started = performance.now();
      const outcome = await collector.sync.sync(id, 'manual');
      clearInterval(sampler);
      if (outcome?.status !== 'SUCCESS') {
        console.error(collector.logger.lines.filter((line) => line.startsWith('error')).join('\n'));
      }
      expect(outcome?.status).toBe('SUCCESS');
      syncs.push({
        cluster: name,
        seconds: (performance.now() - started) / 1000,
        reports: outcome?.counters.reportsWritten ?? 0,
        findings: outcome?.counters.findingsWritten ?? 0,
        peakRssMb: peak,
      });
    }
    kube.reset();
    const sql = await sqlClient(database.url);
    try {
      // History: earlier days repeat today's snapshot, as for a stable fleet.
      for (const [table, columns] of [
        [
          'daily_namespace_stats',
          '"clusterId", namespace, reports, occurrences, "criticalCount", "highCount", "mediumCount", "lowCount", "unknownCount", "fixableCount", "uniqueVulnerabilities"',
        ],
        [
          'daily_namespace_vulnerabilities',
          '"clusterId", namespace, "vulnerabilityId", severity, fixable',
        ],
        ['daily_cluster_stats', '"clusterId", "uniqueVulnerabilities"'],
        ['daily_fleet_stats', '"uniqueVulnerabilities"'],
      ] as const) {
        await sql.query(
          `INSERT INTO ${table} (date, ${columns})
           SELECT t.date - n, ${columns}
           FROM ${table} t CROSS JOIN generate_series(1, $1::int - 1) n
           WHERE t.date = (SELECT max(date) FROM ${table}) ON CONFLICT DO NOTHING`,
          [HISTORY_DAYS],
        );
      }
      await sql.query('ANALYZE');
    } finally {
      await sql.end();
    }
    const total = syncs.reduce((sum, sample) => sum + sample.findings, 0);
    expect(total).toBe(SIZE.clusters * SIZE.reportsPerCluster * SIZE.vulnerabilitiesPerReport);
    // The process holds one page at a time, not a cluster: memory stays flat across clusters.
    const peaks = syncs.map((sample) => sample.peakRssMb);
    expect(Math.max(...peaks) - baseline).toBeLessThan(1024);
  });

  it('keeps the dashboard API under the latency budget for an admin and a scoped user', async () => {
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL: 'http://portal.localhost:8080',
      SESSION_COOKIE_SECURE: 'false',
      DATABASE_POOL_MAX: '20',
      LOG_LEVEL: 'fatal',
    });
    await new Promise<void>((resolve) => testApp.server.listen(0, '127.0.0.1', resolve));
    const port = (testApp.server.address() as AddressInfo).port;
    const users = testApp.app.get(UsersService);
    const ids: Record<string, string> = {};
    for (const [username, isPlatformAdmin] of [
      ['admin', true],
      ['viewer', false],
    ] as const) {
      const existingUser = await testApp.app
        .get(PrismaService)
        .user.findFirst({ where: { username }, select: { id: true } });
      if (existingUser) {
        ids[username] = existingUser.id;
        continue;
      }
      const created = await users.createLocal(
        {
          username,
          displayName: username,
          email: null,
          password: PASSWORD,
          mustChangePassword: false,
          isPlatformAdmin,
        },
        { principal: SYSTEM_ACTOR },
      );
      ids[username] = created.id;
    }
    const cookieFor = async (username: string) => {
      const res = await request(testApp.server)
        .post('/api/v1/auth/login')
        .set(CSRF)
        .send({ username, password: PASSWORD })
        .expect(204);
      const header = res.headers['set-cookie'] as unknown as string[];
      return header.map((cookie) => cookie.split(';')[0]).join('; ');
    };
    const adminCookie = await cookieFor('admin');
    const viewerCookie = await cookieFor('viewer');

    // The viewer sees two whole clusters and one namespace in three others.
    const admin = (method: 'post' | 'put', path: string) =>
      request(testApp.server)[method](`/api/v1/admin/${path}`).set(CSRF).set('Cookie', adminCookie);
    const sql = await sqlClient(database.url);
    try {
      await sql.query("DELETE FROM groups WHERE name = 'load-viewers'");
    } finally {
      await sql.end();
    }
    const group = await admin('post', 'groups').send({ name: 'load-viewers' }).expect(201);
    const groupId = (group.body as { id: string }).id;
    for (const [index, clusterId] of clusterIds.slice(0, 5).entries()) {
      await admin('post', `groups/${groupId}/grants`)
        .send({ clusterId, namespace: index < 2 ? null : 'payments' })
        .expect(201);
    }
    await admin('put', `groups/${groupId}/members/${String(ids['viewer'])}`).expect(204);

    const images = await request(testApp.server)
      .get('/api/v1/images?pageSize=50')
      .set('Cookie', adminCookie)
      .expect(200);
    const imageIds = (images.body as { items: { id: string }[] }).items.map((image) => image.id);

    // Baseline: each endpoint alone, without concurrency (warm cache, best of 3).
    const viewerClusters = clusterIds.slice(0, 5);
    const baselinePaths: [string, string][] = [
      ['overview', 'overview'],
      ['trends', 'trends?days=30'],
      ['trends_cluster', `trends?days=30&clusterId=${clusterIds[0] ?? ''}`],
      ['findings', 'findings?page=5&sort=-severity'],
      [
        'findings_filtered',
        `findings?severity=CRITICAL,HIGH&fixable=true&clusterId=${clusterIds[0] ?? ''}&sort=packageName`,
      ],
      ['findings_search', 'findings?q=lib-synthetic-123'],
      ['findings_image', `findings?imageId=${imageIds[0] ?? ''}`],
      ['vulnerabilities', 'vulnerabilities?page=3&sort=-severity'],
      ['vulnerabilities_filtered', 'vulnerabilities?severity=CRITICAL&sort=-occurrences'],
      ['vulnerability', `vulnerabilities/${cveId(37)}`],
      ['images', 'images?sort=-severity'],
      ['filter_options', 'filter-options'],
      ['cluster', `clusters/${viewerClusters[0] ?? ''}`],
    ];
    const baseline: Record<string, Record<string, number>> = {};
    for (const [user, cookie] of [
      ['admin', adminCookie],
      ['viewer', viewerCookie],
    ] as const) {
      baseline[user] = {};
      for (const [name, path] of baselinePaths) {
        let best = Number.POSITIVE_INFINITY;
        for (let attempt = 0; attempt < 3; attempt += 1) {
          const started = performance.now();
          await request(testApp.server).get(`/api/v1/${path}`).set('Cookie', cookie);
          best = Math.min(best, performance.now() - started);
        }
        baseline[user][name] = Math.round(best);
      }
    }
    console.log('Baseline (ms, one request at a time):', JSON.stringify(baseline, null, 2));
    writeFileSync(`${RESULTS}baseline.json`, JSON.stringify(baseline, null, 2));
    if (process.env['LOAD_BASELINE_ONLY'] === 'true') return;

    const env = {
      BASE_URL: `http://127.0.0.1:${String(port)}`,
      ADMIN_COOKIE: adminCookie,
      VIEWER_COOKIE: viewerCookie,
      CLUSTER_IDS: clusterIds.join(','),
      CVE_IDS: Array.from({ length: 200 }, (_, index) => cveId(index * 37)).join(','),
      IMAGE_IDS: imageIds.join(','),
      VUS: String(VUS),
      DURATION,
      P95_MS: String(P95_MS),
    };
    // Asynchronous on purpose: the api under test runs in this process.
    const result = await run(
      'docker',
      [
        'run',
        '--rm',
        '--network',
        'host',
        '--user',
        `${String(process.getuid?.() ?? 0)}:${String(process.getgid?.() ?? 0)}`,
        '-v',
        `${SCRIPTS}:/scripts:ro`,
        '-v',
        `${RESULTS}:/results`,
        ...Object.keys(env).flatMap((key) => ['-e', key]),
        K6_IMAGE,
        'run',
        '--quiet',
        '--summary-export',
        '/results/k6-summary.json',
        '/scripts/dashboard.js',
      ],
      { ...process.env, ...env },
    );
    writeFileSync(`${RESULTS}k6-output.txt`, result.stdout + result.stderr);
    writeFileSync(
      `${RESULTS}fleet.json`,
      JSON.stringify(
        { size: SIZE, vus: VUS, duration: DURATION, p95Ms: P95_MS, reused, syncs },
        null,
        2,
      ),
    );
    console.log(result.stdout.slice(-8000));
    const summary = JSON.parse(readFileSync(`${RESULTS}k6-summary.json`, 'utf8')) as {
      metrics: Record<string, { count?: number }>;
    };
    // Thresholds pass vacuously without traffic: make sure requests really completed.
    expect(summary.metrics['http_reqs']?.count ?? 0).toBeGreaterThan(100);
    expect(result.status, 'k6 thresholds (see test/load/results/k6-output.txt)').toBe(0);
  });
});
