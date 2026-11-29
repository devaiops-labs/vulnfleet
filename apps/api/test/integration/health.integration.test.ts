import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { healthResponseSchema, problemDetailsSchema } from '@vulnfleet/shared';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase } from '../helpers/database.js';

describe('health endpoints (PostgreSQL via Testcontainers)', () => {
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

  it('GET /health/live returns 200 without touching the database', async () => {
    const res = await request(testApp.server).get('/health/live').expect(200);
    expect(healthResponseSchema.parse(res.body).status).toBe('up');
    expect(res.body.checks).toEqual({});
  });

  it('GET /health/ready returns 200 when the database is reachable', async () => {
    const res = await request(testApp.server).get('/health/ready').expect(200);
    const body = healthResponseSchema.parse(res.body);
    expect(body.checks['database']?.status).toBe('up');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('unknown API routes return Problem Details', async () => {
    const res = await request(testApp.server).get('/api/v1/does-not-exist').expect(404);
    expect(res.headers['content-type']).toContain('application/problem+json');
    const problem = problemDetailsSchema.parse(res.body);
    expect(problem.instance).toBe('/api/v1/does-not-exist');
    expect(JSON.stringify(res.body)).not.toMatch(/at .*\.(js|ts):\d+/);
  });

  it('serves the OpenAPI document', async () => {
    const res = await request(testApp.server).get('/api/docs/openapi.json').expect(200);
    expect(res.body.info.title).toBe('Vulnfleet API');
    expect(Object.keys(res.body.paths as Record<string, unknown>)).toContain('/health/ready');
  });

  it('sets security headers and hides the framework', async () => {
    const res = await request(testApp.server).get('/health/live');
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });
});

describe('health endpoints without a database', () => {
  let testApp: TestApp;

  beforeAll(async () => {
    // Port 1 on loopback: connection refused immediately.
    testApp = await createTestApp('postgresql://nobody:nothing@127.0.0.1:1/none', {
      AUTH_MODE: 'session',
    });
  });

  afterAll(async () => {
    await testApp.app.close();
  });

  it('liveness stays up', async () => {
    await request(testApp.server).get('/health/live').expect(200);
  });

  it('readiness returns 503 with a sanitized reason', async () => {
    const res = await request(testApp.server).get('/health/ready').expect(503);
    const body = healthResponseSchema.parse(res.body);
    expect(body.status).toBe('down');
    expect(body.checks['database']?.error).toBe('unreachable');
    expect(JSON.stringify(res.body)).not.toContain('nothing');
  });
});
