import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi, status } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

/** Every label value of every sample in a Prometheus text exposition. */
function labelValues(text: string): string[] {
  return [...text.matchAll(/="((?:[^"\\]|\\.)*)"/g)].map((match) => match[1] ?? '');
}

describe('Prometheus metrics', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let collector: TestCollector;
  const kube = new FakeKubeApi(FAKE_TOKEN);

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    testApp = await createTestApp(database.url, { AUTH_MODE: 'session' });
    collector = await createTestCollector(database.url);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  it('serves the exposition format without a session, outside /api/v1', async () => {
    const res = await request(testApp.server).get('/metrics').expect(200);
    expect(res.headers['content-type']).toContain('text/plain');
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.text).toContain('vulnfleet_build_info{version="0.0.0-dev",component="api"} 1');
    expect(res.text).toContain('vulnfleet_process_resident_memory_bytes');
    await request(testApp.server).get('/api/v1/metrics').expect(404);
  });

  it('labels HTTP requests with the route template, never ids or query strings', async () => {
    const id = '7a0c5bd2-3c7f-4b7e-9d55-1f2e3d4c5b6a';
    await request(testApp.server).get(`/api/v1/clusters/${id}?secret=value`).expect(401);
    await request(testApp.server).get('/api/v1/no-such-route/abc').expect(404);
    await request(testApp.server).get('/health/ready').expect(200);

    const { text } = await request(testApp.server).get('/metrics').expect(200);
    expect(text).toMatch(
      /vulnfleet_http_requests_total\{method="GET",route="\/api\/v1\/clusters\/:id",status="401",component="api"\} 1/,
    );
    expect(text).toMatch(/route="unmatched",status="404"/);
    expect(text).not.toContain('route="/health/ready"');
    expect(text).not.toContain('route="/metrics"');
    expect(text).toContain('vulnfleet_http_request_duration_seconds_bucket');
    for (const value of labelValues(text)) {
      expect(value).not.toMatch(UUID);
      expect(value).not.toContain('?');
      expect(value).not.toContain('secret');
    }
  });

  it('records sync runs and exports per-cluster state from the database', async () => {
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    const clusterId = await collector.addCluster({
      name: 'alpha',
      apiUrl: kube.url,
      token: FAKE_TOKEN,
    });
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome?.status).toBe('SUCCESS');

    const text = await collector.metrics.render();
    expect(text).toMatch(/vulnfleet_sync_runs_total\{cluster="alpha",status="success"[^}]*\} 1/);
    expect(text).toMatch(
      /vulnfleet_sync_duration_seconds_count\{[^}]*cluster="alpha",status="success"\} 1/,
    );
    expect(text).toMatch(/vulnfleet_cluster_up\{cluster="alpha"[^}]*\} 1/);
    expect(text).toMatch(/vulnfleet_cluster_reports\{cluster="alpha"[^}]*\} 5/);
    expect(text).toMatch(/vulnfleet_clusters\{component="collector"\} 1/);
    const lastSuccess = /vulnfleet_cluster_last_success_timestamp_seconds\{[^}]*\} ([\d.e+]+)/.exec(
      text,
    );
    expect(Number(lastSuccess?.[1])).toBeGreaterThan(Date.now() / 1000 - 60);
    // The token and cluster URL never appear in metrics.
    expect(text).not.toContain(FAKE_TOKEN);
    expect(text).not.toContain(kube.url);

    // A failing cluster is reported as down; a deleted one disappears.
    kube.always = status(401, 'Unauthorized');
    await collector.sync.sync(clusterId, 'manual');
    expect(await collector.metrics.render()).toMatch(
      /vulnfleet_cluster_up\{cluster="alpha"[^}]*\} 0/,
    );
    await collector.prisma.cluster.delete({ where: { id: clusterId } });
    expect(await collector.metrics.render()).not.toMatch(/vulnfleet_cluster_up\{cluster="alpha"/);
  });

  it('answers 404 when disabled', async () => {
    const disabled = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      METRICS_ENABLED: 'false',
    });
    try {
      await request(disabled.server).get('/metrics').expect(404);
    } finally {
      await disabled.app.close();
    }
  });
});
