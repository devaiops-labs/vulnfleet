import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  secretFilterOptionsSchema,
  secretFindingListSchema,
  secretFindingTotalsSchema,
  secretImageListSchema,
  secretImageSchema,
  secretOverviewSchema,
  secretStatusResponseSchema,
} from '@vulnfleet/shared';
import { binaryBody, pdfText } from '../helpers/pdf-text.js';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport } from '../helpers/fixtures.js';

/** The value of a secret that the scanner did not mask: it must never come out of the API. */
const SENTINEL = 'vf-test-sentinel-0123456789abcdef';

/**
 * Data: cluster "alpha" has the exposed secret reports of payments-api (3 secrets),
 * payments-worker (scanned, none), and shop-frontend (2, one unmasked by the scanner).
 * Cluster "bravo" has shop-frontend only; "gamma" cannot list exposed secrets (403).
 * The counted severities stay at their default (Critical and High): secrets show all.
 */
describe('Exposed secrets API and AccessScope', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let alpha: string;
  let bravo: string;
  let gamma: string;

  const as = (grants: string) => ({ 'X-Vulnfleet-Dev-Grants': grants });
  const get = (path: string, headers: Record<string, string> = {}) =>
    request(testApp.server).get(path).set(headers);
  const overview = async (query: string, headers: Record<string, string> = {}) =>
    secretOverviewSchema.parse(
      (await get(`/api/v1/secrets/overview${query}`, headers).expect(200)).body,
    );
  const findings = async (query: string, headers: Record<string, string> = {}) =>
    secretFindingListSchema.parse(
      (await get(`/api/v1/secrets/findings${query}`, headers).expect(200)).body,
    );

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    bravo = await collector.addCluster({ name: 'bravo', apiUrl: kube.url, token: FAKE_TOKEN });
    gamma = await collector.addCluster({ name: 'gamma', apiUrl: kube.url, token: FAKE_TOKEN });

    kube.items.exposedsecretreports = [
      loadReport('secret-payments-api'),
      loadReport('secret-payments-worker'),
      loadReport('secret-shop-frontend'),
    ];
    expect((await collector.sync.sync(alpha, 'manual'))?.secrets?.status).toBe('AVAILABLE');
    kube.items.exposedsecretreports = [loadReport('secret-shop-frontend')];
    expect((await collector.sync.sync(bravo, 'manual'))?.secrets?.status).toBe('AVAILABLE');
    kube.secretForbidden = true;
    expect((await collector.sync.sync(gamma, 'manual'))?.secrets?.status).toBe('UNAVAILABLE');
    testApp = await createTestApp(database.url);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  it('reports the exposed secrets state of every cluster in scope', async () => {
    const status = secretStatusResponseSchema.parse(
      (await get('/api/v1/secrets/status').expect(200)).body,
    );
    expect(status.enabled).toBe(true);
    expect(status.clusters.map((c) => [c.name, c.status, c.reports])).toEqual([
      ['alpha', 'AVAILABLE', 3],
      ['bravo', 'AVAILABLE', 1],
      ['gamma', 'UNAVAILABLE', 0],
    ]);
    expect(status.clusters[2]?.error).toMatch(/forbidden/i);
    const restricted = secretStatusResponseSchema.parse(
      (await get('/api/v1/secrets/status', as(`${bravo}/shop`)).expect(200)).body,
    );
    expect(restricted.clusters.map((c) => c.name)).toEqual(['bravo']);
    const none = secretStatusResponseSchema.parse(
      (await get('/api/v1/secrets/status', as('none')).expect(200)).body,
    );
    expect(none.clusters).toEqual([]);
  });

  it('summarizes secrets, every severity, categories, rules, images, and namespaces', async () => {
    const all = await overview('');
    expect(all.totals).toEqual({
      secrets: 7,
      rules: 5,
      images: 2,
      workloads: 3,
      scannedWorkloads: 4,
      namespaces: 3,
      clusters: 2,
    });
    // Medium and Low are shown although only Critical and High are counted for vulnerabilities.
    expect(all.bySeverity).toEqual({ CRITICAL: 2, HIGH: 1, MEDIUM: 2, LOW: 2, UNKNOWN: 0 });
    expect(all.byCategory.map((c) => c.category)).toEqual(
      expect.arrayContaining(['AWS', 'GitHub', 'AsymmetricPrivateKey', 'Generic', 'Slack']),
    );
    expect(all.topRules[0]).toMatchObject({ severity: 'CRITICAL' });
    // nginx runs in two clusters: 2 workloads with 2 secrets each.
    expect(all.topImages.map((i) => i.reference)).toEqual([
      'index.docker.io/library/nginx:1.27.0',
      'registry.example.com/acme/payments-api:1.4.2',
    ]);
    expect(all.topImages[0]).toMatchObject({ secrets: 4, workloads: 2 });
    const payments = await overview(`?clusterId=${alpha}&namespace=payments`);
    expect(payments.totals).toMatchObject({ secrets: 3, images: 1, scannedWorkloads: 2 });
  });

  it('lists masked secrets with filters, sorting, totals, and filter options', async () => {
    const list = await findings('?pageSize=200');
    expect(list.total).toBe(7);
    expect(list.items[0]?.severity).toBe('CRITICAL');
    expect(JSON.stringify(list)).not.toContain(SENTINEL);
    expect(list.items.find((s) => s.ruleId === 'generic-password')?.match).toBe(
      'password =********',
    );

    const filtered = await findings(`?severity=MEDIUM,LOW&clusterId=${alpha}`);
    expect(filtered.items.map((s) => s.ruleId).sort()).toEqual([
      'generic-password',
      'slack-webhook-url',
    ]);
    expect((await findings('?category=AWS')).total).toBe(1);
    expect((await findings('?ruleId=github-pat')).items[0]?.target).toBe('/root/.git-credentials');
    expect((await findings('?q=settings.env')).total).toBe(1);
    const byTarget = await findings('?sort=target&pageSize=200');
    expect(byTarget.items[0]?.target).toBe('/app/config/settings.env');

    const totals = secretFindingTotalsSchema.parse(
      (await get(`/api/v1/secrets/findings/totals?clusterId=${alpha}`).expect(200)).body,
    );
    expect(totals).toEqual({
      secrets: 5,
      rules: 5,
      images: 2,
      workloads: 2,
      bySeverity: { CRITICAL: 2, HIGH: 1, MEDIUM: 1, LOW: 1, UNKNOWN: 0 },
    });
    const options = secretFilterOptionsSchema.parse(
      (await get(`/api/v1/secrets/filter-options?clusterId=${bravo}`).expect(200)).body,
    );
    expect(options.categories.sort()).toEqual(['Generic', 'Slack']);
    await get('/api/v1/secrets/findings?severity=SEVERE').expect(400);
  });

  it('lists images with exposed secrets and returns one, scanned or not', async () => {
    const images = secretImageListSchema.parse(
      (await get('/api/v1/secrets/images').expect(200)).body,
    );
    expect(images.items.map((i) => i.repository)).toEqual(['acme/payments-api', 'library/nginx']);
    const nginx = images.items[1];
    expect(nginx).toMatchObject({ secrets: 4, workloads: 2, clusters: 2, rules: 2 });
    const one = secretImageSchema.parse(
      (await get(`/api/v1/secrets/images/${nginx?.id ?? ''}`).expect(200)).body,
    );
    expect(one.bySeverity).toMatchObject({ MEDIUM: 2, LOW: 2 });
    // A scanned image without secrets has a summary but is not listed.
    const worker = await collector.prisma.image.findFirstOrThrow({
      where: { repository: 'acme/payments-worker' },
    });
    const clean = secretImageSchema.parse(
      (await get(`/api/v1/secrets/images/${worker.id}`).expect(200)).body,
    );
    expect(clean.secrets).toBe(0);
    await get('/api/v1/secrets/images/6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f').expect(404);
    await get('/api/v1/secrets/images/not-a-uuid').expect(404);
  });

  it('shows a user without grants nothing and a restricted user only their part', async () => {
    const none = as('none');
    expect((await overview('', none)).totals).toMatchObject({ secrets: 0, scannedWorkloads: 0 });
    expect((await findings('', none)).total).toBe(0);
    expect(
      secretImageListSchema.parse((await get('/api/v1/secrets/images', none).expect(200)).body)
        .total,
    ).toBe(0);
    const noOptions = secretFilterOptionsSchema.parse(
      (await get('/api/v1/secrets/filter-options', none).expect(200)).body,
    );
    expect(noOptions).toEqual({ categories: [], rules: [] });

    const shop = as(`${bravo}/shop`);
    expect((await overview('', shop)).totals).toMatchObject({
      secrets: 2,
      images: 1,
      workloads: 1,
      clusters: 1,
    });
    const list = await findings('', shop);
    expect(list.items.every((s) => s.clusterId === bravo && s.namespace === 'shop')).toBe(true);
    const totals = secretFindingTotalsSchema.parse(
      (await get('/api/v1/secrets/findings/totals', shop).expect(200)).body,
    );
    expect(totals.secrets).toBe(2);
    // The image runs in alpha too, but only bravo's workload is counted.
    const images = secretImageListSchema.parse(
      (await get('/api/v1/secrets/images', shop).expect(200)).body,
    );
    expect(images.items).toHaveLength(1);
    expect(images.items[0]).toMatchObject({ workloads: 1, clusters: 1, secrets: 2 });

    const payments = as(`${alpha}/payments`);
    const nginx = await collector.prisma.image.findFirstOrThrow({
      where: { repository: 'library/nginx' },
    });
    await get(`/api/v1/secrets/images/${nginx.id}`, payments).expect(404);
    expect((await findings(`?imageId=${nginx.id}`, payments)).total).toBe(0);
    // A filter outside the scope returns nothing, not the filter's data.
    expect((await findings(`?clusterId=${bravo}`, payments)).total).toBe(0);
  });

  it('leaves excluded namespaces out once the policy is applied', async () => {
    await collector.prisma.namespaceExclusion.create({
      data: { id: crypto.randomUUID(), clusterId: null, namespace: 'shop' },
    });
    try {
      await collector.sync.applyPolicy(alpha);
      await collector.sync.applyPolicy(bravo);
      expect((await overview('')).totals).toMatchObject({ secrets: 3, scannedWorkloads: 2 });
    } finally {
      await collector.prisma.namespaceExclusion.deleteMany();
      await collector.sync.applyPolicy(alpha);
      await collector.sync.applyPolicy(bravo);
    }
  });

  it('exports masked secrets as CSV with the same filters, and audits it', async () => {
    const response = await get(`/api/v1/secrets/findings/export.csv?clusterId=${alpha}`).expect(
      200,
    );
    expect(response.headers['content-type']).toMatch(/^text\/csv/);
    const lines = response.text.trim().split('\r\n');
    expect(lines[0]).toContain('match_masked');
    expect(lines).toHaveLength(6);
    expect(response.text).not.toContain(SENTINEL);
    expect(response.text).toContain('AWS_ACCESS_KEY_ID=********************');
    expect(await collector.prisma.auditEvent.count({ where: { action: 'secrets.exported' } })).toBe(
      1,
    );
    const restricted = await get('/api/v1/secrets/findings/export.csv', as('none')).expect(200);
    expect(restricted.text.trim().split('\r\n')).toHaveLength(1);
  });

  it('refuses exports above EXPORT_MAX_ROWS', async () => {
    const small = await createTestApp(database.url, { EXPORT_MAX_ROWS: '2' });
    try {
      await request(small.server).get('/api/v1/secrets/findings/export.csv').expect(422);
      await request(small.server)
        .get(`/api/v1/secrets/report.pdf?clusterId=${alpha}&namespace=payments`)
        .expect(422);
    } finally {
      await small.app.close();
    }
  });

  it('downloads the exposed secrets of one namespace as a masked PDF, and audits it', async () => {
    const pdf = (query: string, headers: Record<string, string> = {}) =>
      get(`/api/v1/secrets/report.pdf${query}`, headers).buffer(true).parse(binaryBody);
    await pdf('').expect(400);
    await pdf(`?clusterId=${alpha}`).expect(400);
    await pdf('?namespace=payments').expect(400);

    const payments = await pdf(`?clusterId=${alpha}&namespace=payments`).expect(200);
    expect(payments.headers['content-type']).toBe('application/pdf');
    expect(payments.headers['content-disposition']).toMatch(
      /^attachment; filename="vulnfleet-exposed-secrets-payments-\d{4}-\d{2}-\d{2}\.pdf"$/,
    );
    const text = pdfText(payments.body as Buffer);
    for (const expected of [
      'EXPOSED SECRETS REPORT',
      'payments',
      'Executive summary',
      'Images and workloads',
      'payments-api',
      'payments-worker',
      'aws-access-key-id',
      'github-pat',
    ]) {
      expect(text).toContain(expected);
    }
    // Only this namespace, no cluster name, and no product name.
    expect(text).not.toContain('generic-password');
    expect(text).not.toContain('alpha');
    expect(text).not.toContain('Vulnfleet');

    const shop = pdfText(
      (await pdf(`?clusterId=${alpha}&namespace=shop`).expect(200)).body as Buffer,
    );
    expect(shop).toContain('generic-password');
    expect(shop).not.toContain(SENTINEL);

    await pdf(`?clusterId=${bravo}&namespace=shop`, as(`${alpha}/shop`)).expect(404);
    const hidden = await pdf(`?clusterId=${alpha}&namespace=payments`, as(`${alpha}/shop`)).expect(
      200,
    );
    expect(pdfText(hidden.body as Buffer)).not.toContain('aws-access-key-id');
    expect(pdfText(hidden.body as Buffer)).toContain(
      'No exposed secret reports in this namespace yet.',
    );

    const audit = await collector.prisma.auditEvent.findFirst({
      where: { action: 'report.downloaded', targetType: 'secrets' },
      orderBy: { occurredAt: 'asc' },
    });
    expect(audit?.details).toMatchObject({ format: 'pdf', namespace: 'payments', findings: 3 });
  });

  it('answers 404 on every route but status when exposed secrets are disabled', async () => {
    const off = await createTestApp(database.url, { SECRETS_ENABLED: 'false' });
    try {
      const status = secretStatusResponseSchema.parse(
        (await request(off.server).get('/api/v1/secrets/status').expect(200)).body,
      );
      expect(status).toEqual({ enabled: false, clusters: [] });
      for (const path of [
        '/api/v1/secrets/overview',
        '/api/v1/secrets/filter-options',
        '/api/v1/secrets/report.pdf?clusterId=00000000-0000-4000-8000-000000000000&namespace=payments',
        '/api/v1/secrets/findings',
        '/api/v1/secrets/findings/totals',
        '/api/v1/secrets/findings/export.csv',
        '/api/v1/secrets/images',
        '/api/v1/secrets/images/00000000-0000-4000-8000-000000000000',
      ]) {
        await request(off.server).get(path).expect(404);
      }
    } finally {
      await off.app.close();
    }
  });
});
