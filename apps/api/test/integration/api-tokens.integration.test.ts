import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  API_TOKEN_MAX_DAYS,
  apiTokenListSchema,
  createdApiTokenSchema,
  overviewSchema,
} from '@vulnfleet/shared';
import { SYSTEM_ACTOR } from '../../src/auth/principal.js';
import { UsersService } from '../../src/users/users.service.js';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { countEverySeverity, createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const PASSWORD = 'api-token-test-password-1';
const DAY_MS = 86_400_000;

/** Read-only API tokens (docs/adr/0026), with real sessions and real grants. */
describe('API tokens', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let alpha: string;
  let bravo: string;
  let admin: ReturnType<typeof request.agent>;

  const inDays = (days: number) => new Date(Date.now() + days * DAY_MS).toISOString();
  const post = (body: Record<string, unknown>) =>
    admin
      .post('/api/v1/admin/api-tokens')
      .set(CSRF)
      .send({ name: 'ci', expiresAt: inDays(30), ...body });
  const create = async (body: Record<string, unknown>) =>
    createdApiTokenSchema.parse((await post(body).expect(201)).body);
  const list = async () =>
    apiTokenListSchema.parse((await admin.get('/api/v1/admin/api-tokens').expect(200)).body).items;
  const read = (token: string, path: string) =>
    request(testApp.server).get(path).set('Authorization', `Bearer ${token}`);
  const overview = async (token: string) =>
    overviewSchema.parse((await read(token, '/api/v1/overview').expect(200)).body);
  const createGroup = async (name: string) =>
    (
      (await admin.post('/api/v1/admin/groups').set(CSRF).send({ name }).expect(201)).body as {
        id: string;
      }
    ).id;
  const grant = (groupId: string, clusterId: string, namespace: string | null) =>
    admin
      .post(`/api/v1/admin/groups/${groupId}/grants`)
      .set(CSRF)
      .send({ clusterId, namespace })
      .expect(201);

  beforeAll(async () => {
    database = await createTestDatabase();
    await countEverySeverity(database.url);
    await kube.start();
    collector = await createTestCollector(database.url);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    bravo = await collector.addCluster({ name: 'bravo', apiUrl: kube.url, token: FAKE_TOKEN });
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.clustervulnerabilityreports = [loadReport('cluster-node')];
    expect(await collector.sync.sync(alpha, 'manual')).toMatchObject({ status: 'SUCCESS' });
    expect(await collector.sync.sync(bravo, 'manual')).toMatchObject({ status: 'SUCCESS' });
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL: 'http://portal.localhost:8080',
      SESSION_COOKIE_SECURE: 'false',
    });
    await testApp.app.get(UsersService).createLocal(
      {
        username: 'admin',
        displayName: 'Admin',
        email: null,
        password: PASSWORD,
        mustChangePassword: false,
        isPlatformAdmin: true,
      },
      { principal: SYSTEM_ACTOR },
    );
    admin = request.agent(testApp.server);
    await admin
      .post('/api/v1/auth/login')
      .set(CSRF)
      .send({ username: 'admin', password: PASSWORD })
      .expect(204);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  beforeEach(async () => {
    await collector.prisma.apiToken.deleteMany();
    await collector.prisma.group.deleteMany();
    await collector.prisma.auditEvent.deleteMany();
  });

  it('shows the token once and stores only its hash', async () => {
    const created = await create({ allClusters: true, description: ' Nightly export ' });
    expect(created.token).toMatch(/^vfl_[A-Za-z0-9_-]{43}$/);
    expect(created).toMatchObject({
      name: 'ci',
      description: 'Nightly export',
      hint: created.token.slice(0, 8),
      active: true,
      createdBy: 'admin',
      lastUsedAt: null,
    });
    const listed = await admin.get('/api/v1/admin/api-tokens').expect(200);
    expect(listed.text).not.toContain(created.token);
    const stored = JSON.stringify([
      await collector.prisma.apiToken.findMany(),
      await collector.prisma.auditEvent.findMany({ omit: { id: true } }),
    ]);
    expect(stored).not.toContain(created.token);
    expect(stored).toContain('api_token.created');
  });

  it('with every cluster, reads all reports, cluster-scoped ones included', async () => {
    const { token } = await create({ allClusters: true });
    const body = await overview(token);
    expect(body.clusters.map((c) => c.name).sort()).toEqual(['alpha', 'bravo']);
    expect(body.totals.occurrences).toBe(24);
    expect((await list())[0]?.lastUsedAt).not.toBeNull();
  });

  it('with groups, sees exactly what they are granted, and follows every change', async () => {
    const payments = await createGroup('payments');
    const { token } = await create({ groupIds: [payments] });
    // Deny by default: a group without grants shows nothing.
    expect((await overview(token)).totals.occurrences).toBe(0);
    await read(token, `/api/v1/clusters/${alpha}`).expect(404);

    await grant(payments, alpha, 'payments');
    const scoped = await overview(token);
    expect(scoped.clusters.map((c) => c.name)).toEqual(['alpha']);
    expect(scoped.totals.occurrences).toBe(6);
    await read(token, `/api/v1/clusters/${bravo}`).expect(404);
    const csv = await read(token, '/api/v1/findings/export.csv').expect(200);
    expect(csv.text).toContain('payments');
    expect(csv.text).not.toContain('shop');
    const [event] = await collector.prisma.auditEvent.findMany({
      where: { action: 'findings.exported' },
    });
    expect(event).toMatchObject({ actorLabel: 'token:ci', actorUserId: null });

    await admin.delete(`/api/v1/admin/groups/${payments}`).set(CSRF).expect(204);
    expect((await overview(token)).totals.occurrences).toBe(0);
  });

  it('is read-only: no change, no admin area, no session, even with the CSRF header', async () => {
    const { token } = await create({ allClusters: true });
    for (const path of ['/api/v1/admin/clusters', '/api/v1/admin/api-tokens', '/api/v1/auth/me']) {
      await read(token, path).expect(403);
    }
    await request(testApp.server)
      .post('/api/v1/admin/suppressions')
      .set(CSRF)
      .set('Authorization', `Bearer ${token}`)
      .send({ vulnerabilityId: 'CVE-2099-0001', expiresAt: inDays(1) })
      .expect(403);
    // The token decides, not the admin cookie sent next to it.
    await admin.get('/api/v1/admin/clusters').set('Authorization', `Bearer ${token}`).expect(403);
  });

  it('stops working when it expires or is deleted', async () => {
    const { id, token } = await create({ allClusters: true });
    await read(token, '/api/v1/overview').expect(200);
    await collector.prisma.apiToken.update({
      where: { id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    await read(token, '/api/v1/overview').expect(401);
    expect((await list())[0]?.active).toBe(false);
    await collector.prisma.apiToken.update({
      where: { id },
      data: { expiresAt: new Date(Date.now() + DAY_MS) },
    });
    await read(token, '/api/v1/overview').expect(200);
    await admin.delete(`/api/v1/admin/api-tokens/${id}`).set(CSRF).expect(204);
    await read(token, '/api/v1/overview').expect(401);
    await admin.delete(`/api/v1/admin/api-tokens/${id}`).set(CSRF).expect(404);
    await read(`vfl_${'a'.repeat(43)}`, '/api/v1/overview').expect(401);
  });

  it('validates its access, expiry, and name', async () => {
    const group = await createGroup('team');
    await post({}).expect(400);
    await post({ allClusters: true, groupIds: [group] }).expect(400);
    await post({ groupIds: ['6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f'] }).expect(400);
    await post({ allClusters: true, expiresAt: inDays(-1) }).expect(400);
    await post({ allClusters: true, expiresAt: inDays(API_TOKEN_MAX_DAYS + 1) }).expect(400);
    await create({ allClusters: true });
    await post({ name: 'CI', allClusters: true }).expect(409);
  });
});
