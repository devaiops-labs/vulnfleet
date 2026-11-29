import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { clusterSchema, connectionTestSchema, problemDetailsSchema } from '@vulnfleet/shared';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { loadTls } from '../helpers/fixtures.js';
import type pg from 'pg';

const TOKEN = 'eyJhbGciOiJSUzI1NiJ9.api-test-token-0123456789.signature';
const CSRF = { 'X-Vulnfleet-CSRF': '1' };

const validCluster = (overrides: Record<string, unknown> = {}) => ({
  name: 'prod-eu-1',
  displayName: 'Production EU 1',
  apiUrl: 'https://10.20.0.1:6443',
  caCertPem: loadTls('test-ca.crt'),
  token: TOKEN,
  ...overrides,
});

describe('admin clusters API (AUTH_MODE=dev)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let sql: pg.Client;
  const api = () => request(testApp.server);

  const create = (body: Record<string, unknown> = validCluster()) =>
    api().post('/api/v1/admin/clusters').set(CSRF).send(body);

  beforeAll(async () => {
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, { CLUSTER_URL_ALLOW_LOOPBACK: 'false' });
    sql = await sqlClient(database.url);
  });

  afterAll(async () => {
    await sql.end();
    await testApp.app.close();
    await database.drop();
  });

  beforeEach(async () => {
    await sql.query('DELETE FROM clusters; DELETE FROM audit_events;');
  });

  it('registers a cluster and never returns the token', async () => {
    const res = await create().expect(201);
    const cluster = clusterSchema.parse(res.body);
    expect(cluster).toMatchObject({
      name: 'prod-eu-1',
      enabled: true,
      syncIntervalSeconds: 900,
      stale: true,
      lastSyncStatus: null,
    });
    expect(cluster.caCertFingerprintSha256).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    expect(JSON.stringify(res.body)).not.toContain(TOKEN);
    expect(Object.keys(res.body as object)).not.toContain('token');

    const { rows } = await sql.query<{ ciphertext: Buffer; iv: Buffer; version: string }>(
      'SELECT "tokenCiphertext" AS ciphertext, "tokenIv" AS iv, "tokenKeyVersion" AS version FROM clusters',
    );
    expect(rows[0]?.version).toBe('v1');
    expect(rows[0]?.iv).toHaveLength(12);
    expect(rows[0]?.ciphertext.toString('utf8')).not.toContain(TOKEN);
  });

  it('requires the CSRF header on state-changing requests', async () => {
    const res = await api().post('/api/v1/admin/clusters').send(validCluster()).expect(403);
    expect(problemDetailsSchema.parse(res.body).detail).toBe('Missing CSRF header');
  });

  it('validates input and answers with Problem Details listing each field', async () => {
    const res = await create(
      validCluster({ name: 'Not Valid!', apiUrl: 'http://x', token: 'abc123xyz', extra: 1 }),
    ).expect(400);
    expect(res.headers['content-type']).toContain('application/problem+json');
    const problem = problemDetailsSchema.parse(res.body);
    const paths = problem.errors?.map((error) => error.path) ?? [];
    expect(paths).toEqual(expect.arrayContaining(['name', 'apiUrl', 'token', '']));
    expect(JSON.stringify(res.body)).not.toContain('abc123xyz');
  });

  it.each([
    ['https://127.0.0.1:6443', 'not allowed'],
    ['https://localhost:6443', 'loopback'],
    ['https://169.254.169.254', 'not allowed'],
    ['https://metadata.google.internal', 'metadata'],
  ])('blocks the cluster URL %s', async (apiUrl, reason) => {
    const res = await create(validCluster({ apiUrl })).expect(400);
    const problem = problemDetailsSchema.parse(res.body);
    expect(problem.errors?.[0]).toMatchObject({ path: 'apiUrl' });
    expect(problem.errors?.[0]?.message).toContain(reason);
  });

  it('rejects an invalid CA certificate', async () => {
    const res = await create(
      validCluster({ caCertPem: '-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----' }),
    ).expect(400);
    expect(problemDetailsSchema.parse(res.body).errors?.[0]?.path).toBe('caCertPem');
  });

  it('refuses duplicate names with 409', async () => {
    await create().expect(201);
    await create().expect(409);
  });

  it('lists with pagination, sorting, and filtering', async () => {
    for (const name of ['charlie', 'alpha', 'bravo'])
      await create(validCluster({ name, displayName: name.toUpperCase() })).expect(201);
    const found = await api().get('/api/v1/admin/clusters?q=bravo');
    expect(found.status, JSON.stringify(found.body)).toBe(200);
    await api()
      .patch(`/api/v1/admin/clusters/${found.body.items[0].id}`)
      .set(CSRF)
      .send({ enabled: false })
      .expect(200);

    const page1 = await api().get('/api/v1/admin/clusters?pageSize=2&sort=name').expect(200);
    expect(page1.body).toMatchObject({ page: 1, pageSize: 2, total: 3 });
    expect((page1.body as { items: { name: string }[] }).items.map((c) => c.name)).toEqual([
      'alpha',
      'bravo',
    ]);
    const desc = await api().get('/api/v1/admin/clusters?sort=-name').expect(200);
    expect(desc.body.items[0].name).toBe('charlie');
    const enabled = await api().get('/api/v1/admin/clusters?enabled=false').expect(200);
    expect((enabled.body as { items: { name: string }[] }).items.map((c) => c.name)).toEqual([
      'bravo',
    ]);
    await api().get('/api/v1/admin/clusters?sort=-lastSuccessfulSyncAt').expect(200);
    await api().get('/api/v1/admin/clusters?sort=tokenCiphertext').expect(400);
    await api().get('/api/v1/admin/clusters?pageSize=1000').expect(400);
  });

  it('gets, updates, and returns 404 for unknown ids', async () => {
    const { body } = await create().expect(201);
    await api().get(`/api/v1/admin/clusters/${body.id}`).expect(200);
    await api().get('/api/v1/admin/clusters/00000000-0000-4000-8000-000000000000').expect(404);
    await api().get('/api/v1/admin/clusters/not-a-uuid').expect(404);
    const updated = await api()
      .patch(`/api/v1/admin/clusters/${body.id}`)
      .set(CSRF)
      .send({ displayName: 'Renamed', syncIntervalSeconds: 300 })
      .expect(200);
    expect(updated.body).toMatchObject({ displayName: 'Renamed', syncIntervalSeconds: 300 });
    await api()
      .patch(`/api/v1/admin/clusters/${body.id}`)
      .set(CSRF)
      .send({ name: 'renamed' })
      .expect(400);
    await api().patch(`/api/v1/admin/clusters/${body.id}`).set(CSRF).send({}).expect(400);
  });

  it('replaces the token (write-only) with a new ciphertext', async () => {
    const { body } = await create().expect(201);
    const before = await sql.query<{ c: Buffer }>('SELECT "tokenCiphertext" AS c FROM clusters');
    const res = await api()
      .put(`/api/v1/admin/clusters/${body.id}/token`)
      .set(CSRF)
      .send({ token: `${TOKEN}-rotated` })
      .expect(200);
    expect(JSON.stringify(res.body)).not.toContain(TOKEN);
    const after = await sql.query<{ c: Buffer }>('SELECT "tokenCiphertext" AS c FROM clusters');
    expect(after.rows[0]?.c.equals(before.rows[0]?.c ?? Buffer.alloc(0))).toBe(false);
  });

  it('deletes a cluster with its data and keeps the audit trail', async () => {
    const { body } = await create().expect(201);
    await api().delete(`/api/v1/admin/clusters/${body.id}`).set(CSRF).expect(204);
    await api().get(`/api/v1/admin/clusters/${body.id}`).expect(404);
    const audit = await sql.query<{ action: string }>(
      'SELECT action FROM audit_events ORDER BY id',
    );
    expect(audit.rows.map((row) => row.action)).toEqual(['cluster.created', 'cluster.deleted']);
  });

  it('audits every change without secrets', async () => {
    const { body } = await create().expect(201);
    await api()
      .patch(`/api/v1/admin/clusters/${body.id}`)
      .set(CSRF)
      .set('X-Vulnfleet-Dev-User', 'alice')
      .send({ enabled: false })
      .expect(200);
    await api()
      .put(`/api/v1/admin/clusters/${body.id}/token`)
      .set(CSRF)
      .send({ token: `${TOKEN}-2` })
      .expect(200);
    await api().post(`/api/v1/admin/clusters/${body.id}/sync`).set(CSRF).expect(202);
    await api().post(`/api/v1/admin/clusters/${body.id}/connection-tests`).set(CSRF).expect(202);
    const { rows } = await sql.query<{ action: string; actorLabel: string; dump: string }>(
      'SELECT action, "actorLabel", row_to_json(a)::text AS dump FROM audit_events a ORDER BY id',
    );
    expect(rows.map((row) => row.action)).toEqual([
      'cluster.created',
      'cluster.updated',
      'cluster.token_replaced',
      'cluster.sync_requested',
      'cluster.connection_test_requested',
    ]);
    expect(rows[1]?.actorLabel).toBe('dev:alice');
    for (const row of rows) expect(row.dump).not.toContain(TOKEN);
  });

  it('requests a sync and lists sync runs', async () => {
    const { body } = await create().expect(201);
    const res = await api().post(`/api/v1/admin/clusters/${body.id}/sync`).set(CSRF).expect(202);
    expect(res.body.syncRequestedAt).not.toBeNull();
    const runs = await api().get(`/api/v1/admin/clusters/${body.id}/sync-runs`).expect(200);
    expect(runs.body).toMatchObject({ items: [], total: 0, page: 1 });
  });

  it('records a connection test for the collector and reads it back', async () => {
    const { body } = await create().expect(201);
    const res = await api()
      .post(`/api/v1/admin/clusters/${body.id}/connection-tests`)
      .set(CSRF)
      .expect(202);
    const test = connectionTestSchema.parse(res.body);
    expect(test.status).toBe('PENDING');
    const read = await api()
      .get(`/api/v1/admin/clusters/${body.id}/connection-tests/${test.id}`)
      .expect(200);
    expect(read.body.id).toBe(test.id);
    await api()
      .get(
        `/api/v1/admin/clusters/00000000-0000-4000-8000-000000000000/connection-tests/${test.id}`,
      )
      .expect(404);
  });

  it('documents the endpoints in OpenAPI', async () => {
    const res = await api().get('/api/docs/openapi.json').expect(200);
    const paths = Object.keys(res.body.paths as Record<string, unknown>);
    expect(paths).toEqual(
      expect.arrayContaining(['/api/v1/admin/clusters', '/api/v1/admin/clusters/{id}/token']),
    );
  });
});

describe('admin clusters API without a session (AUTH_MODE=session)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;

  beforeAll(async () => {
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, { AUTH_MODE: 'session' });
  });

  afterAll(async () => {
    await testApp.app.close();
    await database.drop();
  });

  it('denies everything except health', async () => {
    await request(testApp.server).get('/api/v1/admin/clusters').expect(401);
    await request(testApp.server)
      .post('/api/v1/admin/clusters')
      .set(CSRF)
      .send(validCluster())
      .expect(401);
    await request(testApp.server).get('/health/live').expect(200);
  });
});
