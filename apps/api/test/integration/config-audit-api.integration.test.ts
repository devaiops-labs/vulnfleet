import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  configAuditFilterOptionsSchema,
  configAuditFindingListSchema,
  configAuditFindingTotalsSchema,
  configAuditOverviewSchema,
  configAuditResourceListSchema,
  configAuditResourceSchema,
  configAuditStatusResponseSchema,
} from '@vulnfleet/shared';
import { binaryBody, pdfText } from '../helpers/pdf-text.js';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport } from '../helpers/fixtures.js';

/**
 * Data: cluster "alpha" has the config audit reports of payments-api (4 failed checks:
 * High, Medium x2, Low), payments-worker (every check passed), the Role shop-admin (Medium
 * and one Unknown), and the cluster-scoped ClusterRole ops-superuser (Critical). Cluster
 * "bravo" has shop-admin only; "gamma" cannot list config audit reports (403).
 */
describe('Config audit API and AccessScope', () => {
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
    configAuditOverviewSchema.parse(
      (await get(`/api/v1/config-audit/overview${query}`, headers).expect(200)).body,
    );
  const findings = async (query: string, headers: Record<string, string> = {}) =>
    configAuditFindingListSchema.parse(
      (await get(`/api/v1/config-audit/findings${query}`, headers).expect(200)).body,
    );
  const resources = async (query: string, headers: Record<string, string> = {}) =>
    configAuditResourceListSchema.parse(
      (await get(`/api/v1/config-audit/resources${query}`, headers).expect(200)).body,
    );

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    bravo = await collector.addCluster({ name: 'bravo', apiUrl: kube.url, token: FAKE_TOKEN });
    gamma = await collector.addCluster({ name: 'gamma', apiUrl: kube.url, token: FAKE_TOKEN });

    kube.items.configauditreports = [
      loadReport('config-payments-api'),
      loadReport('config-payments-worker'),
      loadReport('config-shop-role'),
    ];
    kube.items.clusterconfigauditreports = [loadReport('config-cluster-role')];
    expect((await collector.sync.sync(alpha, 'manual'))?.configAudit?.status).toBe('AVAILABLE');
    kube.items.configauditreports = [loadReport('config-shop-role')];
    kube.items.clusterconfigauditreports = [];
    expect((await collector.sync.sync(bravo, 'manual'))?.configAudit?.status).toBe('AVAILABLE');
    kube.configAuditForbidden = true;
    expect((await collector.sync.sync(gamma, 'manual'))?.configAudit?.status).toBe('UNAVAILABLE');
    testApp = await createTestApp(database.url);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  it('reports the config audit state of every cluster in scope', async () => {
    const status = configAuditStatusResponseSchema.parse(
      (await get('/api/v1/config-audit/status').expect(200)).body,
    );
    expect(status.enabled).toBe(true);
    expect(status.clusters.map((c) => [c.name, c.status, c.reports])).toEqual([
      ['alpha', 'AVAILABLE', 4],
      ['bravo', 'AVAILABLE', 1],
      ['gamma', 'UNAVAILABLE', 0],
    ]);
    expect(status.clusters[2]?.error).toMatch(/forbidden/i);
    const restricted = configAuditStatusResponseSchema.parse(
      (await get('/api/v1/config-audit/status', as(`${bravo}/shop`)).expect(200)).body,
    );
    expect(restricted.clusters.map((c) => c.name)).toEqual(['bravo']);
    const none = configAuditStatusResponseSchema.parse(
      (await get('/api/v1/config-audit/status', as('none')).expect(200)).body,
    );
    expect(none.clusters).toEqual([]);
  });

  it('summarizes failed checks, every severity, kinds, checks, resources, and namespaces', async () => {
    const all = await overview('');
    expect(all.totals).toEqual({
      failedChecks: 9,
      checks: 7,
      resources: 4,
      scannedResources: 5,
      namespaces: 3,
      clusters: 2,
    });
    expect(all.bySeverity).toEqual({ CRITICAL: 1, HIGH: 1, MEDIUM: 4, LOW: 1, UNKNOWN: 2 });
    expect(all.byKind).toEqual([
      { kind: 'ReplicaSet', resources: 1, failedChecks: 4 },
      { kind: 'Role', resources: 2, failedChecks: 4 },
      { kind: 'ClusterRole', resources: 1, failedChecks: 1 },
    ]);
    expect(all.topChecks[0]).toMatchObject({ checkId: 'KSV046', severity: 'CRITICAL' });
    expect(all.topChecks.find((c) => c.checkId === 'KSV049')).toMatchObject({ resources: 2 });
    expect(all.topResources[0]).toMatchObject({
      kind: 'ClusterRole',
      name: 'ops-superuser',
      namespace: '',
      failedChecks: 1,
    });
    expect(all.topNamespaces.map((n) => [n.clusterName, n.namespace])).toEqual([
      ['alpha', 'payments'],
      ['alpha', 'shop'],
      ['bravo', 'shop'],
    ]);
    const payments = await overview(`?clusterId=${alpha}&namespace=payments`);
    expect(payments.totals).toMatchObject({
      failedChecks: 4,
      resources: 1,
      scannedResources: 2,
      clusters: 1,
    });
  });

  it('lists failed checks with filters, sorting, totals, and filter options', async () => {
    const list = await findings('?pageSize=200');
    expect(list.total).toBe(9);
    expect(list.items[0]).toMatchObject({ severity: 'CRITICAL', scope: 'CLUSTER', namespace: '' });
    const privileged = list.items.find((c) => c.checkId === 'KSV017');
    expect(privileged).toMatchObject({
      title: 'Privileged container',
      resourceKind: 'ReplicaSet',
      resourceName: 'payments-api-7d9f8b6c5',
      remediation: "Change 'containers[].securityContext.privileged' to 'false'.",
    });

    const filtered = await findings(`?severity=MEDIUM,LOW&clusterId=${alpha}`);
    expect(filtered.items.map((c) => c.checkId).sort()).toEqual([
      'KSV001',
      'KSV012',
      'KSV021',
      'KSV049',
    ]);
    expect((await findings('?checkId=KSV049')).total).toBe(2);
    expect((await findings('?kind=Role')).total).toBe(4);
    expect((await findings('?category=Custom')).total).toBe(2);
    expect((await findings('?q=allowPrivilegeEscalation')).total).toBe(1);
    expect((await findings(`?resourceId=${privileged?.resourceId ?? ''}`)).total).toBe(4);
    const byCheck = await findings('?sort=checkId&pageSize=200');
    const ids = byCheck.items.map((c) => c.checkId);
    expect(ids.indexOf('KSV001')).toBeLessThan(ids.indexOf('KSV017'));
    expect(ids.indexOf('KSV017')).toBeLessThan(ids.indexOf('KSV046'));

    const totals = configAuditFindingTotalsSchema.parse(
      (await get(`/api/v1/config-audit/findings/totals?clusterId=${alpha}`).expect(200)).body,
    );
    expect(totals).toEqual({
      failedChecks: 7,
      checks: 7,
      resources: 3,
      bySeverity: { CRITICAL: 1, HIGH: 1, MEDIUM: 3, LOW: 1, UNKNOWN: 1 },
    });
    const options = configAuditFilterOptionsSchema.parse(
      (await get(`/api/v1/config-audit/filter-options?clusterId=${bravo}`).expect(200)).body,
    );
    expect(options.categories).toEqual(['Custom', 'Kubernetes Security Check']);
    expect(options.kinds).toEqual(['Role']);
    expect(options.namespaces).toEqual([{ clusterId: bravo, namespace: 'shop' }]);
    expect(options.checks).toHaveLength(2);
    expect(options.checks).toEqual(
      expect.arrayContaining([
        { checkId: 'KSV-CUSTOM-1', title: 'Custom policy with an unknown severity' },
        { checkId: 'KSV049', title: 'Manage configmaps' },
      ]),
    );
    await get('/api/v1/config-audit/findings?severity=SEVERE').expect(400);
  });

  it('lists audited resources, failing or not, and returns one', async () => {
    const all = await resources('');
    expect(all.total).toBe(5);
    expect(all.items[0]).toMatchObject({ resourceKind: 'ClusterRole', scope: 'CLUSTER' });
    const failing = await resources('?failing=true');
    expect(failing.total).toBe(4);
    const worker = (await resources('?failing=false')).items[0];
    expect(worker).toMatchObject({
      resourceName: 'payments-worker-55f6c7d8b9',
      failedChecks: 0,
      passedChecks: 2,
      scanner: 'Trivy 0.69.3',
    });
    expect((await resources('?kind=Role&sort=-failedChecks')).total).toBe(2);
    expect((await resources('?q=ops-super')).total).toBe(1);
    const one = configAuditResourceSchema.parse(
      (await get(`/api/v1/config-audit/resources/${worker?.id ?? ''}`).expect(200)).body,
    );
    expect(one.passedChecks).toBe(2);
    await get('/api/v1/config-audit/resources/6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f').expect(404);
    await get('/api/v1/config-audit/resources/not-a-uuid').expect(404);
  });

  it('shows a user without grants nothing and a restricted user only their part', async () => {
    const none = as('none');
    expect((await overview('', none)).totals).toMatchObject({
      failedChecks: 0,
      scannedResources: 0,
    });
    expect((await findings('', none)).total).toBe(0);
    expect((await resources('', none)).total).toBe(0);
    const noOptions = configAuditFilterOptionsSchema.parse(
      (await get('/api/v1/config-audit/filter-options', none).expect(200)).body,
    );
    expect(noOptions).toEqual({ categories: [], checks: [], kinds: [], namespaces: [] });

    const shop = as(`${bravo}/shop`);
    expect((await overview('', shop)).totals).toMatchObject({
      failedChecks: 2,
      resources: 1,
      clusters: 1,
    });
    const list = await findings('', shop);
    expect(list.items.every((c) => c.clusterId === bravo && c.namespace === 'shop')).toBe(true);
    const totals = configAuditFindingTotalsSchema.parse(
      (await get('/api/v1/config-audit/findings/totals', shop).expect(200)).body,
    );
    expect(totals.failedChecks).toBe(2);

    // A namespace grant never shows cluster-scoped resources; a whole-cluster grant does.
    const payments = as(`${alpha}/payments`);
    expect((await findings('?kind=ClusterRole', payments)).total).toBe(0);
    const clusterRole = (await resources('?kind=ClusterRole')).items[0];
    await get(`/api/v1/config-audit/resources/${clusterRole?.id ?? ''}`, payments).expect(404);
    expect((await findings('?kind=ClusterRole', as(alpha))).total).toBe(1);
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
      expect((await overview('')).totals).toMatchObject({
        failedChecks: 5,
        scannedResources: 3,
      });
    } finally {
      await collector.prisma.namespaceExclusion.deleteMany();
      await collector.sync.applyPolicy(alpha);
      await collector.sync.applyPolicy(bravo);
    }
  });

  it('exports failed checks as CSV with the same filters, and audits it', async () => {
    const response = await get(
      `/api/v1/config-audit/findings/export.csv?clusterId=${alpha}`,
    ).expect(200);
    expect(response.headers['content-type']).toMatch(/^text\/csv/);
    const lines = response.text.trim().split('\r\n');
    expect(lines[0]).toContain('check_id');
    expect(lines[0]).toContain('remediation');
    expect(lines).toHaveLength(8);
    expect(
      await collector.prisma.auditEvent.count({ where: { action: 'config_audit.exported' } }),
    ).toBe(1);
    const restricted = await get('/api/v1/config-audit/findings/export.csv', as('none')).expect(
      200,
    );
    expect(restricted.text.trim().split('\r\n')).toHaveLength(1);
  });

  it('refuses exports above EXPORT_MAX_ROWS', async () => {
    const small = await createTestApp(database.url, { EXPORT_MAX_ROWS: '2' });
    try {
      await request(small.server).get('/api/v1/config-audit/findings/export.csv').expect(422);
      await request(small.server)
        .get(`/api/v1/config-audit/report.pdf?clusterId=${alpha}&namespace=payments`)
        .expect(422);
    } finally {
      await small.app.close();
    }
  });

  it('downloads the config audit of one namespace as a PDF, and audits it', async () => {
    const pdf = (query: string, headers: Record<string, string> = {}) =>
      get(`/api/v1/config-audit/report.pdf${query}`, headers).buffer(true).parse(binaryBody);
    await pdf('').expect(400);
    await pdf(`?clusterId=${alpha}`).expect(400);
    await pdf('?namespace=payments').expect(400);

    const payments = await pdf(`?clusterId=${alpha}&namespace=payments`).expect(200);
    expect(payments.headers['content-type']).toBe('application/pdf');
    expect(payments.headers['content-disposition']).toMatch(
      /^attachment; filename="vulnfleet-config-audit-payments-\d{4}-\d{2}-\d{2}\.pdf"$/,
    );
    const text = pdfText(payments.body as Buffer);
    for (const expected of [
      'CONFIG AUDIT REPORT',
      'payments',
      'Executive summary',
      'Resources',
      'payments-api-7d9f8b6c5',
      'payments-worker-55f6c7d8b9',
      'KSV017',
      'Privileged container',
    ]) {
      expect(text).toContain(expected);
    }
    // Only this namespace, no cluster-scoped resources, no cluster name, no product name.
    expect(text).not.toContain('KSV049');
    expect(text).not.toContain('ops-superuser');
    expect(text).not.toContain('alpha');
    expect(text).not.toContain('Vulnfleet');

    await pdf(`?clusterId=${bravo}&namespace=shop`, as(`${alpha}/shop`)).expect(404);
    const hidden = await pdf(`?clusterId=${alpha}&namespace=payments`, as(`${alpha}/shop`)).expect(
      200,
    );
    expect(pdfText(hidden.body as Buffer)).not.toContain('KSV017');
    expect(pdfText(hidden.body as Buffer)).toContain(
      'No config audit reports in this namespace yet.',
    );

    const audit = await collector.prisma.auditEvent.findFirst({
      where: { action: 'report.downloaded', targetType: 'config_audit' },
      orderBy: { occurredAt: 'asc' },
    });
    expect(audit?.details).toMatchObject({ format: 'pdf', namespace: 'payments', findings: 4 });
  });

  it('answers 404 on every route but status when config audit is disabled', async () => {
    const off = await createTestApp(database.url, { CONFIG_AUDIT_ENABLED: 'false' });
    try {
      const status = configAuditStatusResponseSchema.parse(
        (await request(off.server).get('/api/v1/config-audit/status').expect(200)).body,
      );
      expect(status).toEqual({ enabled: false, clusters: [] });
      for (const path of [
        '/api/v1/config-audit/overview',
        '/api/v1/config-audit/filter-options',
        '/api/v1/config-audit/report.pdf?clusterId=00000000-0000-4000-8000-000000000000&namespace=payments',
        '/api/v1/config-audit/findings',
        '/api/v1/config-audit/findings/totals',
        '/api/v1/config-audit/findings/export.csv',
        '/api/v1/config-audit/resources',
        '/api/v1/config-audit/resources/00000000-0000-4000-8000-000000000000',
      ]) {
        await request(off.server).get(path).expect(404);
      }
    } finally {
      await off.app.close();
    }
  });
});
