import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  clusterDashboardSchema,
  filterOptionsSchema,
  findingListSchema,
  imageListSchema,
  namespaceExclusionListSchema,
  namespaceExclusionSchema,
  overviewSchema,
  trendSchema,
  vulnerabilitySettingsSchema,
} from '@vulnfleet/shared';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };

/**
 * Namespace exclusions (docs/adr/0018), end to end: collector, stored data, and every
 * dashboard read. Cluster "alpha" holds every namespaced fixture (namespaces payments,
 * shop, legacy) plus the cluster-scoped report; "beta" holds the shop fixtures only.
 */
describe('namespace exclusions', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let alpha: string;
  let beta: string;

  const get = (path: string, headers: Record<string, string> = {}) =>
    request(testApp.server).get(path).set(headers);
  const overview = async (headers: Record<string, string> = {}) =>
    overviewSchema.parse((await get('/api/v1/overview', headers).expect(200)).body);
  const findingTotal = async (query: string, headers: Record<string, string> = {}) =>
    findingListSchema.parse(
      (await get(`/api/v1/findings?pageSize=200${query}`, headers).expect(200)).body,
    ).total;
  const exclude = (body: Record<string, unknown>) =>
    request(testApp.server).post('/api/v1/admin/namespace-exclusions').set(CSRF).send(body);
  const applySettings = async () => {
    await collector.scheduler.tick();
    await collector.scheduler.idle();
  };

  let before: { occurrences: number; payments: number; shopAlpha: number; shopBeta: number };

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.clustervulnerabilityreports = [loadReport('cluster-node')];
    expect(await collector.sync.sync(alpha, 'manual')).toMatchObject({ status: 'SUCCESS' });
    beta = await collector.addCluster({ name: 'beta', apiUrl: kube.url, token: FAKE_TOKEN });
    kube.items.vulnerabilityreports = ['shop-frontend', 'shop-cache'].map(loadReport);
    kube.items.clustervulnerabilityreports = [];
    expect(await collector.sync.sync(beta, 'manual')).toMatchObject({ status: 'SUCCESS' });
    testApp = await createTestApp(database.url);
    before = {
      occurrences: (await overview()).totals.occurrences,
      payments: await findingTotal(`&clusterId=${alpha}&namespace=payments`),
      shopAlpha: await findingTotal(`&clusterId=${alpha}&namespace=shop`),
      shopBeta: await findingTotal(`&clusterId=${beta}&namespace=shop`),
    };
    expect(before.payments).toBeGreaterThan(0);
    expect(before.shopAlpha).toBeGreaterThan(0);
    expect(before.shopBeta).toBeGreaterThan(0);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  let paymentsId: string;

  it('leave a namespace of one cluster out of every number, list, and export', async () => {
    const created = namespaceExclusionSchema.parse(
      (
        await exclude({
          clusterId: alpha,
          namespace: ' Payments ',
          description: 'Test workloads, not exposed.',
        }).expect(201)
      ).body,
    );
    paymentsId = created.id;
    expect(created).toMatchObject({
      clusterId: alpha,
      clusterName: 'alpha',
      namespace: 'payments',
    });

    await applySettings();
    const body = await overview();
    expect(body.totals.occurrences).toBe(before.occurrences - before.payments);
    expect(body.topNamespaces.map((entry) => entry.namespace)).not.toContain('payments');
    expect(await findingTotal(`&clusterId=${alpha}&namespace=payments`)).toBe(0);
    expect(await findingTotal('&q=payments')).toBe(0);

    const options = filterOptionsSchema.parse(
      (await get('/api/v1/filter-options').expect(200)).body,
    );
    expect(options.namespaces).not.toContainEqual({ clusterId: alpha, namespace: 'payments' });
    const cluster = clusterDashboardSchema.parse(
      (await get(`/api/v1/clusters/${alpha}`).expect(200)).body,
    );
    expect(cluster.namespaces.map((ns) => ns.namespace)).not.toContain('payments');
    const images = imageListSchema.parse(
      (await get('/api/v1/images?pageSize=200').expect(200)).body,
    );
    expect(images.items.map((image) => image.repository)).not.toContain('acme/payments-api');
    const trend = trendSchema.parse((await get('/api/v1/trends?days=7').expect(200)).body);
    expect(trend.points.at(-1)?.occurrences).toBe(body.totals.occurrences);
    const csv = await get(`/api/v1/findings/export.csv?clusterId=${alpha}`).expect(200);
    expect(csv.text).not.toContain(',payments,');

    const settings = vulnerabilitySettingsSchema.parse(
      (await get('/api/v1/settings/vulnerabilities').expect(200)).body,
    );
    expect(settings.namespaceExclusions).toBe(1);
  });

  it('apply to one cluster only, or to every cluster', async () => {
    expect(await findingTotal(`&clusterId=${alpha}&namespace=shop`)).toBe(before.shopAlpha);
    expect(await findingTotal(`&clusterId=${beta}&namespace=shop`)).toBe(before.shopBeta);
    const everywhere = namespaceExclusionSchema.parse(
      (await exclude({ namespace: 'shop' }).expect(201)).body,
    );
    expect(everywhere).toMatchObject({ clusterId: null, clusterName: null });
    await applySettings();
    expect(await findingTotal(`&clusterId=${alpha}&namespace=shop`)).toBe(0);
    expect(await findingTotal(`&clusterId=${beta}&namespace=shop`)).toBe(0);
    expect((await overview()).totals.occurrences).toBe(
      before.occurrences - before.payments - before.shopAlpha - before.shopBeta,
    );
    await request(testApp.server)
      .delete(`/api/v1/admin/namespace-exclusions/${everywhere.id}`)
      .set(CSRF)
      .expect(204);
    await applySettings();
    expect(await findingTotal(`&clusterId=${beta}&namespace=shop`)).toBe(before.shopBeta);
  });

  it('are unique per cluster and namespace, and validated', async () => {
    await exclude({ clusterId: alpha, namespace: 'payments' }).expect(409);
    await exclude({ namespace: 'kube-system' }).expect(201);
    await exclude({ namespace: 'kube-system' }).expect(409);
    await exclude({ namespace: 'Not a namespace!' }).expect(400);
    await exclude({ namespace: '' }).expect(400);
    await exclude({ namespace: 'x'.repeat(64) }).expect(400);
    await exclude({ namespace: 'ok', description: 'x'.repeat(501) }).expect(400);
    await exclude({ clusterId: '00000000-0000-4000-8000-000000000000', namespace: 'ok' }).expect(
      400,
    );
  });

  it('apply to new data written by a sync', async () => {
    const changed = loadReport('payments-api');
    (changed.metadata as { resourceVersion?: string }).resourceVersion = '9999';
    kube.items.vulnerabilityreports = [
      ...NAMESPACED_FIXTURES.filter((name) => name !== 'payments-api').map(loadReport),
      changed,
    ];
    kube.items.clustervulnerabilityreports = [loadReport('cluster-node')];
    expect(await collector.sync.sync(alpha, 'manual')).toMatchObject({ status: 'SUCCESS' });
    expect(await findingTotal(`&clusterId=${alpha}&namespace=payments`)).toBe(0);
  });

  it('can be edited, listed, searched, and are audited', async () => {
    const updated = namespaceExclusionSchema.parse(
      (
        await request(testApp.server)
          .patch(`/api/v1/admin/namespace-exclusions/${paymentsId}`)
          .set(CSRF)
          .send({ description: '' })
          .expect(200)
      ).body,
    );
    expect(updated.description).toBeNull();
    const all = namespaceExclusionListSchema.parse(
      (await get('/api/v1/admin/namespace-exclusions').expect(200)).body,
    );
    expect(all.items.map((item) => item.namespace)).toEqual(['kube-system', 'payments']);
    const search = namespaceExclusionListSchema.parse(
      (await get('/api/v1/admin/namespace-exclusions?q=alph').expect(200)).body,
    );
    expect(search.items.map((item) => item.id)).toEqual([paymentsId]);
    const audit = await get('/api/v1/admin/audit-events?action=namespace_exclusion.created').expect(
      200,
    );
    expect(JSON.stringify(audit.body)).toContain('payments');
    await request(testApp.server)
      .patch('/api/v1/admin/namespace-exclusions/00000000-0000-4000-8000-000000000000')
      .set(CSRF)
      .send({ description: 'x' })
      .expect(404);
  });

  it('are for platform admins only', async () => {
    const restricted = { 'X-Vulnfleet-Dev-Grants': `${alpha}/payments` };
    await get('/api/v1/admin/namespace-exclusions', restricted).expect(403);
    await request(testApp.server)
      .post('/api/v1/admin/namespace-exclusions')
      .set({ ...CSRF, ...restricted })
      .send({ namespace: 'legacy' })
      .expect(403);
    // A user granted only an excluded namespace sees nothing.
    expect((await overview(restricted)).totals.occurrences).toBe(0);
    expect(await findingTotal('', restricted)).toBe(0);
    expect((await overview({ 'X-Vulnfleet-Dev-Grants': 'none' })).totals.occurrences).toBe(0);
  });

  it('can be removed: the namespace is reported again', async () => {
    await request(testApp.server)
      .delete(`/api/v1/admin/namespace-exclusions/${paymentsId}`)
      .set(CSRF)
      .expect(204);
    await applySettings();
    expect(await findingTotal(`&clusterId=${alpha}&namespace=payments`)).toBe(before.payments);
    await request(testApp.server)
      .delete(`/api/v1/admin/namespace-exclusions/${paymentsId}`)
      .set(CSRF)
      .expect(404);
  });

  it('are deleted with their cluster', async () => {
    await exclude({ clusterId: beta, namespace: 'shop' }).expect(201);
    await request(testApp.server).delete(`/api/v1/admin/clusters/${beta}`).set(CSRF).expect(204);
    const all = namespaceExclusionListSchema.parse(
      (await get('/api/v1/admin/namespace-exclusions').expect(200)).body,
    );
    expect(all.items.map((item) => item.clusterId)).not.toContain(beta);
  });
});
