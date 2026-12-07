import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  clusterDashboardSchema,
  filterOptionsSchema,
  findingListSchema,
  imageListSchema,
  imageListTotalsSchema,
  overviewSchema,
  trendSchema,
  vulnerabilityDetailSchema,
  vulnerabilityListSchema,
  vulnerabilityListTotalsSchema,
  type VulnerabilityListTotals,
} from '@vulnfleet/shared';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { countEverySeverity, createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

/**
 * Data: cluster "alpha" has every fixture (payments, shop, legacy, and one cluster-scoped
 * report); cluster "bravo" has payments-api and the cluster-scoped report.
 *
 * alpha: 12 findings (payments 6, shop 3, legacy 2, cluster-scoped 1); bravo: 5.
 */
describe('dashboard API and AccessScope', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let alpha: string;
  let bravo: string;

  /** Restricted principal (development provider) with the given grants. */
  const as = (grants: string) => ({ 'X-Vulnfleet-Dev-Grants': grants });
  const get = (path: string, headers: Record<string, string> = {}) =>
    request(testApp.server).get(path).set(headers);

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
    kube.items.vulnerabilityreports = [loadReport('payments-api')];
    expect(await collector.sync.sync(bravo, 'manual')).toMatchObject({ status: 'SUCCESS' });
    testApp = await createTestApp(database.url);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  describe('as a platform admin (everything in scope)', () => {
    it('returns fleet totals and a summary per cluster', async () => {
      const response = await get('/api/v1/overview').expect(200);
      const overview = overviewSchema.parse(response.body);
      expect(overview.totals.occurrences).toBe(17);
      expect(overview.reports).toBe(8);
      expect(overview.clusters.map((c) => c.name)).toEqual(['alpha', 'bravo']);
      const [a, b] = overview.clusters;
      expect(a?.totals.occurrences).toBe(12);
      expect(b?.totals).toMatchObject({ occurrences: 5, uniqueVulnerabilities: 5 });
      // Unique CVEs are counted, not summed: 0001-0008 plus one GHSA.
      expect(overview.totals.uniqueVulnerabilities).toBe(9);
      expect(a?.stale).toBe(false);
      // Lexicographic by severity: alpha/payments (2 critical), then bravo/payments and
      // alpha/legacy tie on critical and high; bravo has a medium.
      expect(
        overview.topNamespaces.map((n) => `${n.clusterName}/${n.namespace}`).slice(0, 3),
      ).toEqual(['alpha/payments', 'bravo/payments', 'alpha/legacy']);
    });

    it('narrows the overview to one cluster with clusterId', async () => {
      const one = overviewSchema.parse(
        (await get(`/api/v1/overview?clusterId=${bravo}`).expect(200)).body,
      );
      expect(one.clusters.map((c) => c.name)).toEqual(['bravo']);
      expect(one.totals).toMatchObject({ occurrences: 5, uniqueVulnerabilities: 5 });
      expect(one.reports).toBe(one.clusters[0]?.reports);
      expect(one.reports).toBeLessThan(8);
      expect(one.topNamespaces.length).toBeGreaterThan(0);
      expect(one.topNamespaces.every((n) => n.clusterName === 'bravo')).toBe(true);
      const alphaOnly = overviewSchema.parse(
        (await get(`/api/v1/overview?clusterId=${alpha}`).expect(200)).body,
      );
      expect(alphaOnly.totals.occurrences).toBe(12);
      expect(alphaOnly.clusters[0]?.totals).toEqual(alphaOnly.totals);
      await get('/api/v1/overview?clusterId=00000000-0000-4000-8000-000000000000').expect(404);
      await get('/api/v1/overview?clusterId=alpha').expect(400);
    });

    it('lists namespaces of a cluster, with cluster-scoped reports under ""', async () => {
      const body = clusterDashboardSchema.parse(
        (await get(`/api/v1/clusters/${alpha}`).expect(200)).body,
      );
      expect(body.namespaces.map((n) => n.namespace)).toEqual(['', 'legacy', 'payments', 'shop']);
      const payments = body.namespaces.find((n) => n.namespace === 'payments');
      expect(payments).toMatchObject({ reports: 2, images: 1 });
      expect(payments?.totals).toMatchObject({
        occurrences: 6,
        uniqueVulnerabilities: 4,
        fixable: 4,
      });
      expect(payments?.totals.bySeverity).toEqual({
        CRITICAL: 2,
        HIGH: 1,
        MEDIUM: 2,
        LOW: 1,
        UNKNOWN: 0,
      });
    });

    it('filters, sorts, and paginates findings', async () => {
      const page = findingListSchema.parse(
        (
          await get(`/api/v1/findings?clusterId=${alpha}&severity=CRITICAL,HIGH&pageSize=3`).expect(
            200,
          )
        ).body,
      );
      // payments 3, shop 1, legacy 2, cluster-scoped 1
      expect(page.total).toBe(7);
      expect(page.items).toHaveLength(3);
      expect(page.items.map((f) => f.severity)).toEqual(['CRITICAL', 'CRITICAL', 'CRITICAL']);
      expect(page.items[0]?.image).toBe('registry.example.com/acme/payments-api:1.4.2');

      const fixable = findingListSchema.parse(
        (await get(`/api/v1/findings?namespace=payments&fixable=true`).expect(200)).body,
      );
      expect(fixable.total).toBe(4 + 2);

      const search = findingListSchema.parse(
        (await get('/api/v1/findings?q=openssl').expect(200)).body,
      );
      expect(search.items.every((f) => f.packageName === 'openssl-synthetic')).toBe(true);
      expect(search.total).toBe(3); // alpha: api + worker; bravo: api

      // LIKE wildcards are literal.
      expect((await get('/api/v1/findings?q=%25').expect(200)).body).toMatchObject({ total: 0 });
    });

    it('rejects invalid filters with 400', async () => {
      await get('/api/v1/findings?severity=EXTREME').expect(400);
      await get('/api/v1/findings?clusterId=not-a-uuid').expect(400);
      await get('/api/v1/findings?sort=password').expect(400);
      await get('/api/v1/trends?days=1000').expect(400);
    });

    it('searches vulnerabilities and shows where one occurs', async () => {
      const list = vulnerabilityListSchema.parse(
        (await get('/api/v1/vulnerabilities?q=CVE-2099-000').expect(200)).body,
      );
      expect(list.items[0]).toMatchObject({ severity: 'CRITICAL' });
      const top = list.items.find((v) => v.id === 'CVE-2099-0001');
      expect(top).toMatchObject({
        occurrences: 3,
        clusters: 2,
        namespaces: 2,
        images: 1,
        fixable: true,
      });

      const detail = vulnerabilityDetailSchema.parse(
        (await get('/api/v1/vulnerabilities/CVE-2099-0001').expect(200)).body,
      );
      expect(detail.affected.map((a) => `${a.clusterName}/${a.namespace}`)).toEqual([
        'alpha/payments',
        'bravo/payments',
      ]);
      await get('/api/v1/vulnerabilities/CVE-1900-0000').expect(404);
      await get('/api/v1/vulnerabilities/..%2Fetc').expect(404);
    });

    it('lists images with their totals', async () => {
      const images = imageListSchema.parse((await get('/api/v1/images').expect(200)).body);
      const payments = images.items.find((i) => i.reference.includes('payments-api'));
      expect(payments).toMatchObject({ workloads: 3, clusters: 2 });
      expect(images.items[0]?.totals.bySeverity.CRITICAL).toBeGreaterThan(0);
    });

    it('counts every vulnerability matching the filters, not just one page', async () => {
      const totals = vulnerabilityListTotalsSchema.parse(
        (await get('/api/v1/vulnerabilities/totals').expect(200)).body,
      );
      // Same 9 unique vulnerabilities and 17 findings as the overview.
      expect(totals).toMatchObject({ uniqueVulnerabilities: 9, occurrences: 17 });
      const sum = (t: VulnerabilityListTotals) =>
        Object.values(t.bySeverity).reduce((a, b) => a + b, 0);
      expect(sum(totals)).toBe(9);

      // Agrees with the list for the same filters, whatever the page size.
      for (const filter of [
        '',
        `clusterId=${alpha}&severity=CRITICAL,HIGH`,
        'q=openssl',
        'fixable=true',
      ]) {
        const list = vulnerabilityListSchema.parse(
          (await get(`/api/v1/vulnerabilities?pageSize=200&${filter}`).expect(200)).body,
        );
        const filtered = vulnerabilityListTotalsSchema.parse(
          (await get(`/api/v1/vulnerabilities/totals?${filter}&page=3&sort=id`).expect(200)).body,
        );
        expect(filtered.uniqueVulnerabilities).toBe(list.total);
        expect(sum(filtered)).toBe(list.total);
        expect(filtered.occurrences).toBe(list.items.reduce((a, v) => a + v.occurrences, 0));
        expect(filtered.fixable).toBe(list.items.filter((v) => v.fixable).length);
        for (const severity of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const) {
          expect(filtered.bySeverity[severity]).toBe(
            list.items.filter((v) => v.severity === severity).length,
          );
        }
      }
      await get('/api/v1/vulnerabilities/totals?severity=EXTREME').expect(400);
    });

    it('counts every image matching the filters and the vulnerabilities they carry', async () => {
      const totals = imageListTotalsSchema.parse(
        (await get('/api/v1/images/totals').expect(200)).body,
      );
      const list = imageListSchema.parse(
        (await get('/api/v1/images?pageSize=200').expect(200)).body,
      );
      expect(totals.images).toBe(list.total);
      expect(totals.workloads).toBe(8);
      expect(totals.totals).toMatchObject({ occurrences: 17, uniqueVulnerabilities: 9 });
      expect(totals.totals.occurrences).toBe(
        list.items.reduce((a, i) => a + i.totals.occurrences, 0),
      );

      const payments = imageListTotalsSchema.parse(
        (await get('/api/v1/images/totals?q=payments-api&page=2').expect(200)).body,
      );
      expect(payments).toMatchObject({ images: 1, workloads: 3 });
      expect(payments.totals.uniqueVulnerabilities).toBe(4);

      const none = imageListTotalsSchema.parse(
        (await get('/api/v1/images/totals?q=no-such-image').expect(200)).body,
      );
      expect(none).toMatchObject({ images: 0, workloads: 0 });
      expect(none.totals).toMatchObject({ occurrences: 0, uniqueVulnerabilities: 0, fixable: 0 });
    });

    it('returns daily trend points from the snapshots', async () => {
      const trend = trendSchema.parse(
        (await get(`/api/v1/trends?clusterId=${alpha}&days=7`).expect(200)).body,
      );
      expect(trend.points).toHaveLength(1);
      expect(trend.points[0]).toMatchObject({ occurrences: 12, uniqueVulnerabilities: 9 });
    });

    it('exports findings as CSV, neutralizing spreadsheet formulas', async () => {
      const response = await get('/api/v1/findings/export.csv?namespace=legacy').expect(200);
      expect(response.headers['content-type']).toMatch(/^text\/csv/);
      expect(response.headers['content-disposition']).toMatch(
        /attachment; filename="vulnfleet-findings-/,
      );
      const lines = response.text
        .replace(/^\uFEFF/, '')
        .trim()
        .split('\r\n');
      expect(lines[0]).toBe(
        'cluster,namespace,resource_kind,resource_name,container,image,vulnerability_id,severity,score,package,ecosystem,package_purl,installed_version,fixed_version,fix_available,title,link,published_at,last_modified_at,os,scanned_at',
      );
      expect(lines).toHaveLength(1 + 2);
      // The javascript: link was dropped at ingestion; the HTML title is plain text.
      expect(response.text).not.toContain('javascript:');
      expect(response.text).toContain('<script>alert(1)</script>');
    });

    it('refuses exports above EXPORT_MAX_ROWS', async () => {
      const small = await createTestApp(database.url, { EXPORT_MAX_ROWS: '5' });
      try {
        const response = await request(small.server).get('/api/v1/findings/export.csv').expect(422);
        expect(response.body.detail).toMatch(/limit is 5/);
      } finally {
        await small.app.close();
      }
    });
  });

  describe('restricted scopes never leak data', () => {
    const paymentsOnly = () => as(`${alpha}/payments`);

    it('limits every total to the granted namespace', async () => {
      const overview = overviewSchema.parse(
        (await get('/api/v1/overview', paymentsOnly()).expect(200)).body,
      );
      expect(overview.clusters.map((c) => c.name)).toEqual(['alpha']);
      expect(overview.totals).toMatchObject({
        occurrences: 6,
        uniqueVulnerabilities: 4,
        fixable: 4,
      });
      expect(overview.reports).toBe(2);
      expect(overview.images).toBe(1);
      expect(overview.clusters[0]?.totals.occurrences).toBe(6);
      expect(overview.topNamespaces.map((n) => n.namespace)).toEqual(['payments']);
    });

    it('narrows the overview to a cluster without widening the grants', async () => {
      const one = overviewSchema.parse(
        (await get(`/api/v1/overview?clusterId=${alpha}`, paymentsOnly()).expect(200)).body,
      );
      expect(one.totals).toMatchObject({ occurrences: 6, uniqueVulnerabilities: 4 });
      expect(one.reports).toBe(2);
      expect(one.topNamespaces.map((n) => n.namespace)).toEqual(['payments']);
      // A cluster outside the grants is not found, as on /clusters/:id.
      await get(`/api/v1/overview?clusterId=${bravo}`, paymentsOnly()).expect(404);
    });

    it('hides other namespaces, other clusters, and cluster-scoped reports', async () => {
      const body = clusterDashboardSchema.parse(
        (await get(`/api/v1/clusters/${alpha}`, paymentsOnly()).expect(200)).body,
      );
      expect(body.namespaces.map((n) => n.namespace)).toEqual(['payments']);
      await get(`/api/v1/clusters/${bravo}`, paymentsOnly()).expect(404);

      const findings = findingListSchema.parse(
        (await get('/api/v1/findings?pageSize=200', paymentsOnly()).expect(200)).body,
      );
      expect(findings.total).toBe(6);
      expect(findings.items.every((f) => f.clusterId === alpha && f.namespace === 'payments')).toBe(
        true,
      );

      // Asking for out-of-scope data explicitly returns nothing, not an error that confirms it exists.
      for (const path of [
        `/api/v1/findings?clusterId=${bravo}`,
        '/api/v1/findings?namespace=shop',
        '/api/v1/findings?namespace=',
        '/api/v1/vulnerabilities?q=GHSA',
        '/api/v1/images?q=nginx',
      ]) {
        expect((await get(path, paymentsOnly()).expect(200)).body).toMatchObject({
          total: 0,
          items: [],
        });
      }
    });

    it('scopes vulnerability search and details', async () => {
      const list = vulnerabilityListSchema.parse(
        (await get('/api/v1/vulnerabilities', paymentsOnly()).expect(200)).body,
      );
      expect(list.items.map((v) => v.id).sort()).toEqual([
        'CVE-2099-0001',
        'CVE-2099-0002',
        'CVE-2099-0003',
        'CVE-2099-0004',
      ]);
      const shared = list.items.find((v) => v.id === 'CVE-2099-0001');
      expect(shared).toMatchObject({ occurrences: 2, clusters: 1 });

      const detail = vulnerabilityDetailSchema.parse(
        (await get('/api/v1/vulnerabilities/CVE-2099-0001', paymentsOnly()).expect(200)).body,
      );
      expect(detail.affected.map((a) => a.clusterName)).toEqual(['alpha']);
      // Exists in the fleet (shop, cluster-scoped), but not in this scope.
      await get('/api/v1/vulnerabilities/GHSA-xxxx-yyyy-zzzz', paymentsOnly()).expect(404);
      await get('/api/v1/vulnerabilities/CVE-2099-0006', paymentsOnly()).expect(404);
    });

    it('scopes images, trends, filter options, and exports', async () => {
      const images = imageListSchema.parse(
        (await get('/api/v1/images', paymentsOnly()).expect(200)).body,
      );
      expect(images.items).toHaveLength(1);
      expect(images.items[0]).toMatchObject({ workloads: 2, clusters: 1 });
      expect(images.items[0]?.totals).toMatchObject({ occurrences: 6, uniqueVulnerabilities: 4 });

      const trend = trendSchema.parse(
        (await get('/api/v1/trends', paymentsOnly()).expect(200)).body,
      );
      expect(trend.points[0]).toMatchObject({ occurrences: 6, uniqueVulnerabilities: 4 });
      const otherTrend = trendSchema.parse(
        (await get(`/api/v1/trends?clusterId=${bravo}`, paymentsOnly()).expect(200)).body,
      );
      expect(otherTrend.points).toEqual([]);

      const options = filterOptionsSchema.parse(
        (await get('/api/v1/filter-options', paymentsOnly()).expect(200)).body,
      );
      expect(options.clusters.map((c) => c.name)).toEqual(['alpha']);
      expect(options.namespaces).toEqual([{ clusterId: alpha, namespace: 'payments' }]);

      const csv = await get('/api/v1/findings/export.csv', paymentsOnly()).expect(200);
      const rows = csv.text.trim().split('\r\n').slice(1);
      expect(rows).toHaveLength(6);
      expect(rows.every((row) => row.startsWith('alpha,payments,'))).toBe(true);
    });

    it('scopes the vulnerability and image counters', async () => {
      const vulns = vulnerabilityListTotalsSchema.parse(
        (await get('/api/v1/vulnerabilities/totals', paymentsOnly()).expect(200)).body,
      );
      expect(vulns).toMatchObject({ uniqueVulnerabilities: 4, occurrences: 6 });
      const images = imageListTotalsSchema.parse(
        (await get('/api/v1/images/totals', paymentsOnly()).expect(200)).body,
      );
      expect(images).toMatchObject({ images: 1, workloads: 2 });
      expect(images.totals).toMatchObject({ occurrences: 6, uniqueVulnerabilities: 4 });

      // Out-of-scope filters count nothing, rather than confirming that the data exists.
      for (const query of [`clusterId=${bravo}`, 'namespace=shop', 'namespace=', 'q=GHSA']) {
        expect(
          vulnerabilityListTotalsSchema.parse(
            (await get(`/api/v1/vulnerabilities/totals?${query}`, paymentsOnly()).expect(200)).body,
          ),
        ).toMatchObject({ uniqueVulnerabilities: 0, occurrences: 0, fixable: 0 });
        expect(
          imageListTotalsSchema.parse(
            (await get(`/api/v1/images/totals?${query}`, paymentsOnly()).expect(200)).body,
          ),
        ).toMatchObject({ images: 0, workloads: 0, totals: { occurrences: 0 } });
      }
    });

    it('shows cluster-scoped reports only with a whole-cluster grant', async () => {
      const whole = overviewSchema.parse(
        (await get('/api/v1/overview', as(bravo)).expect(200)).body,
      );
      expect(whole.totals.occurrences).toBe(5);
      const body = clusterDashboardSchema.parse(
        (await get(`/api/v1/clusters/${bravo}`, as(bravo)).expect(200)).body,
      );
      expect(body.namespaces.map((n) => n.namespace)).toEqual(['', 'payments']);

      const mixed = overviewSchema.parse(
        (await get('/api/v1/overview', as(`${alpha}/payments,${bravo}/payments`)).expect(200)).body,
      );
      expect(mixed.totals.occurrences).toBe(6 + 4);
      await get('/api/v1/vulnerabilities/CVE-2099-0006', as(`${bravo}/payments`)).expect(404);
    });

    it('denies everything without grants, or with an invalid grants header', async () => {
      for (const headers of [as('none'), as('not-a-uuid'), as(`${alpha}/payments,garbage`)]) {
        const overview = overviewSchema.parse(
          (await get('/api/v1/overview', headers).expect(200)).body,
        );
        expect(overview).toMatchObject({ reports: 0, images: 0, clusters: [] });
        expect(overview.totals.occurrences).toBe(0);
        expect((await get('/api/v1/findings', headers).expect(200)).body).toMatchObject({
          total: 0,
        });
        expect(
          (await get('/api/v1/vulnerabilities/totals', headers).expect(200)).body,
        ).toMatchObject({ uniqueVulnerabilities: 0, occurrences: 0 });
        expect((await get('/api/v1/images/totals', headers).expect(200)).body).toMatchObject({
          images: 0,
          workloads: 0,
          totals: { occurrences: 0, uniqueVulnerabilities: 0 },
        });
      }
    });

    it('keeps admin endpoints for platform admins only', async () => {
      await get('/api/v1/admin/clusters', paymentsOnly()).expect(403);
    });
  });
});
