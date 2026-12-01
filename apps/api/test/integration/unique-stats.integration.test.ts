import request from 'supertest';
import type pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { overviewSchema, trendSchema } from '@vulnfleet/shared';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { countEverySeverity, createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

/**
 * Unique-CVE counts stored at sync time (daily_cluster_stats, daily_fleet_stats) must
 * equal the live count over findings, for every kind of scope, and survive a cluster
 * deletion (fleet counts are then computed live until the collector rebuilds them).
 */
describe('stored unique-CVE counts match the live counts', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  let sql: pg.Client;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let alpha: string;
  let bravo: string;
  const as = (grants: string) => ({ 'X-Vulnfleet-Dev-Grants': grants });

  const live = async (where: string) => {
    const { rows } = await sql.query<{ count: number }>(
      `SELECT COUNT(DISTINCT "vulnerabilityId")::int AS count FROM findings WHERE ${where}`,
    );
    return rows[0]?.count ?? 0;
  };
  const overview = async (headers: Record<string, string> = {}) =>
    overviewSchema.parse((await request(testApp.server).get('/api/v1/overview').set(headers)).body);
  const lastUnique = async (path: string) => {
    const trend = trendSchema.parse((await request(testApp.server).get(path).expect(200)).body);
    return trend.points.at(-1)?.uniqueVulnerabilities;
  };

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
    kube.items.vulnerabilityreports = [loadReport('payments-api'), loadReport('shop-cache')];
    kube.items.clustervulnerabilityreports = [];
    expect(await collector.sync.sync(bravo, 'manual')).toMatchObject({ status: 'SUCCESS' });
    testApp = await createTestApp(database.url);
    sql = await sqlClient(database.url);
  });

  afterAll(async () => {
    await sql.end();
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  it('stores per-cluster and fleet counts equal to the findings', async () => {
    const { rows } = await sql.query<{ clusterId: string; uniqueVulnerabilities: number }>(
      'SELECT "clusterId", "uniqueVulnerabilities" FROM daily_cluster_stats',
    );
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.uniqueVulnerabilities).toBe(await live(`"clusterId" = '${row.clusterId}'`));
    }
    const fleet = await sql.query<{ uniqueVulnerabilities: number }>(
      'SELECT "uniqueVulnerabilities" FROM daily_fleet_stats',
    );
    expect(fleet.rows[0]?.uniqueVulnerabilities).toBe(await live('TRUE'));
  });

  it('overview per-cluster counts match for admins, whole-cluster and namespace grants', async () => {
    const admin = await overview();
    for (const cluster of admin.clusters) {
      expect(cluster.totals.uniqueVulnerabilities).toBe(
        await live(`"clusterId" = '${cluster.id}'`),
      );
    }
    const whole = await overview(as(alpha));
    expect(whole.clusters.map((c) => c.totals.uniqueVulnerabilities)).toEqual([
      await live(`"clusterId" = '${alpha}'`),
    ]);
    const partial = await overview(as(`${alpha}/payments,${bravo}`));
    const byId = new Map(partial.clusters.map((c) => [c.id, c.totals.uniqueVulnerabilities]));
    expect(byId.get(alpha)).toBe(await live(`"clusterId" = '${alpha}' AND namespace = 'payments'`));
    expect(byId.get(bravo)).toBe(await live(`"clusterId" = '${bravo}'`));
    expect(partial.totals.uniqueVulnerabilities).toBe(
      await live(
        `("clusterId" = '${alpha}' AND namespace = 'payments') OR "clusterId" = '${bravo}'`,
      ),
    );
    // No grants: nothing, stored counts included.
    const none = await overview(as('none'));
    expect(none.clusters).toEqual([]);
    expect(none.totals.uniqueVulnerabilities).toBe(0);
  });

  it('trends use the stored counts and fall back to live after a cluster deletion', async () => {
    expect(await lastUnique('/api/v1/trends?days=7')).toBe(await live('TRUE'));
    expect(await lastUnique(`/api/v1/trends?days=7&clusterId=${bravo}`)).toBe(
      await live(`"clusterId" = '${bravo}'`),
    );
    await request(testApp.server)
      .delete(`/api/v1/admin/clusters/${bravo}`)
      .set('X-Vulnfleet-CSRF', '1')
      .expect(204);
    const fleet = await sql.query('SELECT 1 FROM daily_fleet_stats');
    expect(fleet.rowCount).toBe(0);
    // A different "days" value avoids the short trend cache of the first request.
    expect(await lastUnique('/api/v1/trends?days=8')).toBe(await live('TRUE'));
    await collector.scheduler.runRetention();
    const rebuilt = await sql.query<{ uniqueVulnerabilities: number }>(
      'SELECT "uniqueVulnerabilities" FROM daily_fleet_stats',
    );
    expect(rebuilt.rows[0]?.uniqueVulnerabilities).toBe(await live('TRUE'));
  });
});
