import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { findingListSchema, overviewSchema, suppressionSchema } from '@vulnfleet/shared';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport } from '../helpers/fixtures.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const VULNERABILITY = 'CVE-2099-0002';
const NGINX = 'index.docker.io/library/nginx';

/**
 * Suppressions limited to a scope (docs/adr/0025), end to end. CVE-2099-0002 (High, in
 * libsample) is reported in payments/api and in shop/frontend (nginx:1.27.0), in both the
 * alpha and the beta cluster: four occurrences.
 */
describe('scoped suppressions', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let alpha: string;
  let beta: string;

  const expiresAt = () => new Date(Date.now() + 86_400_000).toISOString();
  const suppress = (scope: Record<string, unknown>) =>
    request(testApp.server)
      .post('/api/v1/admin/suppressions')
      .set(CSRF)
      .send({ vulnerabilityId: VULNERABILITY, expiresAt: expiresAt(), ...scope });
  const apply = async () => {
    await collector.scheduler.tick();
    await collector.scheduler.idle();
  };
  /** Where the vulnerability is still counted, as "cluster/namespace". */
  const places = async () => {
    const res = await request(testApp.server)
      .get(`/api/v1/findings?pageSize=200&vulnerabilityId=${VULNERABILITY}`)
      .expect(200);
    return findingListSchema
      .parse(res.body)
      .items.map((f) => `${f.clusterId === alpha ? 'alpha' : 'beta'}/${f.namespace}`)
      .sort();
  };
  const ALL = ['alpha/payments', 'alpha/shop', 'beta/payments', 'beta/shop'];

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url);
    kube.items.vulnerabilityreports = ['payments-api', 'shop-frontend'].map(loadReport);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    beta = await collector.addCluster({ name: 'beta', apiUrl: kube.url, token: FAKE_TOKEN });
    for (const id of [alpha, beta]) {
      expect(await collector.sync.sync(id, 'manual')).toMatchObject({ status: 'SUCCESS' });
    }
    testApp = await createTestApp(database.url);
    expect(await places()).toEqual(ALL);
  });

  afterEach(async () => {
    await collector.prisma.vulnerabilitySuppression.deleteMany();
    await apply();
    expect(await places()).toEqual(ALL);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  it.each([
    ['cluster', () => ({ clusterId: alpha }), ['beta/payments', 'beta/shop']],
    ['namespace', () => ({ namespace: ' Shop ' }), ['alpha/payments', 'beta/payments']],
    ['image, every tag', () => ({ image: NGINX }), ['alpha/payments', 'beta/payments']],
    ['image and tag', () => ({ image: `${NGINX}:1.27.0` }), ['alpha/payments', 'beta/payments']],
    ['another tag', () => ({ image: `${NGINX}:1.28.0` }), ALL],
    ['package', () => ({ packageName: 'libsample' }), []],
    ['another package', () => ({ packageName: 'zlib' }), ALL],
    [
      'every part at once',
      () => ({ clusterId: beta, namespace: 'shop', image: NGINX, packageName: 'libsample' }),
      ['alpha/payments', 'alpha/shop', 'beta/payments'],
    ],
    [
      'parts that do not go together',
      () => ({ clusterId: beta, namespace: 'payments', image: NGINX }),
      ALL,
    ],
  ])('limited by %s', async (_name, scope, expected) => {
    suppressionSchema.parse((await suppress(scope()).expect(201)).body);
    await apply();
    expect(await places()).toEqual(expected);

    // The stored counts follow the findings, and a rewritten report gets the same answer.
    const occurrences = async () =>
      overviewSchema.parse((await request(testApp.server).get('/api/v1/overview').expect(200)).body)
        .totals.occurrences;
    const total = await occurrences();
    expect(total).toBe(await collector.prisma.finding.count({ where: { counted: true } }));
    await collector.prisma.vulnerabilityReport.updateMany({ data: { contentHash: 'stale' } });
    for (const id of [alpha, beta]) await collector.sync.sync(id, 'manual');
    expect(await places()).toEqual(expected);
    expect(await occurrences()).toBe(total);
  });

  it('one vulnerability can have several scopes, each of them once', async () => {
    const created = suppressionSchema.parse(
      (await suppress({ clusterId: alpha, namespace: 'shop' }).expect(201)).body,
    );
    expect(created).toMatchObject({
      clusterId: alpha,
      clusterName: 'alpha',
      namespace: 'shop',
      image: null,
      packageName: null,
    });
    await suppress({ clusterId: beta, namespace: 'shop' }).expect(201);
    await suppress({ clusterId: beta, namespace: 'shop' }).expect(409);
    await suppress({}).expect(201);
    await suppress({}).expect(409);
    await apply();
    expect(await places()).toEqual([]);
  });

  it('refuses a scope that cannot match', async () => {
    await suppress({ clusterId: '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f' }).expect(400);
    await suppress({ namespace: 'Not a namespace' }).expect(400);
    await suppress({ image: 'ghcr.io/acme/api@sha256:abcd' }).expect(400);
  });

  it('an expired one is counted again', async () => {
    const { id } = suppressionSchema.parse(
      (await suppress({ namespace: 'shop' }).expect(201)).body,
    );
    await apply();
    expect(await places()).toEqual(['alpha/payments', 'beta/payments']);
    await collector.prisma.vulnerabilitySuppression.update({
      where: { id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    await apply();
    expect(await places()).toEqual(ALL);
  });
});
