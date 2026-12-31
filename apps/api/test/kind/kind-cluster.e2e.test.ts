import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestDatabase } from '../helpers/database.js';
import { loadReport, loadTls, type ReportFixture } from '../helpers/fixtures.js';
import { createKubectl, eventually, resolveE2eKubeconfig, type Kubectl } from './kubectl.js';

/**
 * End-to-end collection against a disposable kind cluster created by
 * scripts/kind-e2e.mjs. It exercises the real Trivy CRDs, the RBAC manifest
 * from deploy/cluster-rbac, ServiceAccount token auth, and TLS with the
 * cluster CA. It never runs against any other cluster (see kubectl.ts).
 */
const repoFile = (path: string) => new URL(`../../../../${path}`, import.meta.url);
const fixtureFile = (path: string) => new URL(`../fixtures/${path}`, import.meta.url);

const SA = 'system:serviceaccount:trivy-system:vulnfleet-reader';
const NAMESPACED = ['payments-api', 'payments-worker', 'shop-cache'];
const CLUSTER_SCOPED = ['cluster-node'];
const SBOM_NAMESPACED = ['sbom-payments-api', 'sbom-payments-worker'];
const SBOM_CLUSTER_SCOPED = ['sbom-cluster-node'];
const SECRET_NAMESPACED = ['secret-payments-api', 'secret-payments-worker', 'secret-shop-frontend'];
const CONFIG_NAMESPACED = ['config-payments-api', 'config-payments-worker', 'config-shop-role'];
const CONFIG_CLUSTER_SCOPED = ['config-cluster-role'];

/** Strips server-owned metadata so a fixture can be applied as a new object. */
function manifest(fixture: ReportFixture): string {
  const metadata = { ...fixture.metadata };
  delete metadata.uid;
  delete metadata.resourceVersion;
  return JSON.stringify({ ...fixture, metadata });
}

describe('collection from a kind cluster', () => {
  let kubectl: Kubectl;
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let apiUrl: string;
  let caCertPem: string;
  let token: string;
  let clusterId: string;

  const reportCount = () => collector.prisma.vulnerabilityReport.count({ where: { clusterId } });
  const canI = async (verb: string, resource: string) =>
    (
      await kubectl.run(['auth', 'can-i', verb, resource, '--all-namespaces', `--as=${SA}`])
    ).stdout.trim();

  beforeAll(async () => {
    kubectl = createKubectl(await resolveE2eKubeconfig());

    for (const crd of [
      'vulnerabilityreports',
      'clustervulnerabilityreports',
      'sbomreports',
      'clustersbomreports',
      'exposedsecretreports',
      'configauditreports',
      'clusterconfigauditreports',
    ]) {
      await kubectl.ok(
        ['apply', '-f', '-'],
        readFileSync(fixtureFile(`crds/aquasecurity.github.io_${crd}.yaml`), 'utf8'),
      );
      await kubectl.ok([
        'wait',
        '--for=condition=Established',
        '--timeout=60s',
        `crd/${crd}.aquasecurity.github.io`,
      ]);
    }
    // trivy-system stands for the namespace of an installed Trivy Operator.
    for (const namespace of ['trivy-system', 'payments', 'shop']) {
      await kubectl.ok(
        ['apply', '-f', '-'],
        JSON.stringify({ apiVersion: 'v1', kind: 'Namespace', metadata: { name: namespace } }),
      );
    }
    await kubectl.ok(
      ['apply', '-f', '-'],
      readFileSync(repoFile('deploy/cluster-rbac/vulnfleet-reader.yaml'), 'utf8'),
    );
    for (const name of [
      ...NAMESPACED,
      ...CLUSTER_SCOPED,
      ...SBOM_NAMESPACED,
      ...SBOM_CLUSTER_SCOPED,
      ...SECRET_NAMESPACED,
      ...CONFIG_NAMESPACED,
      ...CONFIG_CLUSTER_SCOPED,
    ]) {
      await kubectl.ok(['apply', '-f', '-'], manifest(loadReport(name)));
    }

    // The token controller fills the Secret asynchronously.
    await eventually(async () => {
      const data = await kubectl.ok([
        'get',
        'secret',
        '-n',
        'trivy-system',
        'vulnfleet-reader-token',
        '-o',
        'jsonpath={.data.token}',
      ]);
      token = Buffer.from(data, 'base64').toString('utf8');
      return token.length > 0;
    });
    apiUrl = (
      await kubectl.ok(['config', 'view', '--raw', '-o', 'jsonpath={.clusters[0].cluster.server}'])
    ).trim();
    const caData = await kubectl.ok([
      'config',
      'view',
      '--raw',
      '-o',
      'jsonpath={.clusters[0].cluster.certificate-authority-data}',
    ]);
    caCertPem = Buffer.from(caData, 'base64').toString('utf8');

    database = await createTestDatabase();
    collector = await createTestCollector(database.url, {
      SYNC_PAGE_SIZE: '2',
      SYNC_REQUEST_TIMEOUT_MS: '15000',
    });
    clusterId = await collector.addCluster({ name: 'kind-e2e', apiUrl, token, caCertPem });
  }, 180_000);

  afterAll(async () => {
    await collector.close();
    await database.drop();
  });

  it('grants the reader only list access to Trivy reports', async () => {
    expect(await canI('list', 'vulnerabilityreports.aquasecurity.github.io')).toBe('yes');
    expect(await canI('watch', 'clustervulnerabilityreports.aquasecurity.github.io')).toBe('yes');
    expect(await canI('delete', 'vulnerabilityreports.aquasecurity.github.io')).toBe('no');
    expect(await canI('list', 'sbomreports.aquasecurity.github.io')).toBe('yes');
    expect(await canI('list', 'clustersbomreports.aquasecurity.github.io')).toBe('yes');
    expect(await canI('delete', 'sbomreports.aquasecurity.github.io')).toBe('no');
    expect(await canI('list', 'exposedsecretreports.aquasecurity.github.io')).toBe('yes');
    expect(await canI('delete', 'exposedsecretreports.aquasecurity.github.io')).toBe('no');
    expect(await canI('list', 'configauditreports.aquasecurity.github.io')).toBe('yes');
    expect(await canI('list', 'clusterconfigauditreports.aquasecurity.github.io')).toBe('yes');
    expect(await canI('delete', 'configauditreports.aquasecurity.github.io')).toBe('no');
    expect(await canI('list', 'secrets')).toBe('no');
    expect(await canI('list', 'pods')).toBe('no');
    expect(await canI('create', 'serviceaccounts/token')).toBe('no');
  });

  it('passes the connection test', async () => {
    const testId = randomUUID();
    await collector.prisma.connectionTest.create({ data: { id: testId, clusterId } });
    await collector.scheduler.tick();
    await collector.scheduler.idle();
    const result = await collector.prisma.connectionTest.findUniqueOrThrow({
      where: { id: testId },
    });
    expect(result.status).toBe('SUCCEEDED');
  });

  it('syncs every report, paging through the real API', async () => {
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome).toMatchObject({ status: 'SUCCESS', errorMessage: null });
    expect(outcome?.counters.pages).toBeGreaterThanOrEqual(3);
    expect(await reportCount()).toBe(NAMESPACED.length + CLUSTER_SCOPED.length);
    const namespaces = await collector.prisma.vulnerabilityReport.findMany({
      where: { clusterId },
      select: { namespace: true },
      distinct: ['namespace'],
      orderBy: { namespace: 'asc' },
    });
    expect(namespaces.map((row) => row.namespace)).toEqual(['', 'payments', 'shop']);
    // SBOM stage: both workloads of acme/payments-api share one image SBOM.
    expect(outcome?.sbom).toMatchObject({ status: 'AVAILABLE', error: null });
    expect(await collector.prisma.sbomReport.count({ where: { clusterId } })).toBe(
      SBOM_NAMESPACED.length + SBOM_CLUSTER_SCOPED.length,
    );
    expect(await collector.prisma.imageSbom.count()).toBe(2);
    // Exposed secret stage: stored masked, one row per secret.
    expect(outcome?.secrets).toMatchObject({ status: 'AVAILABLE', error: null });
    expect(await collector.prisma.secretReport.count({ where: { clusterId } })).toBe(
      SECRET_NAMESPACED.length,
    );
    const unmasked = await collector.prisma.secretFinding.count({
      where: { clusterId, match: { contains: 'vf-test-sentinel' } },
    });
    expect(unmasked).toBe(0);
    // Config audit stage: namespaced and cluster-scoped, failed checks only.
    expect(outcome?.configAudit).toMatchObject({ status: 'AVAILABLE', error: null });
    expect(await collector.prisma.configAuditReport.count({ where: { clusterId } })).toBe(
      CONFIG_NAMESPACED.length + CONFIG_CLUSTER_SCOPED.length,
    );
    expect(
      await collector.prisma.configAuditFinding.count({ where: { clusterId, namespace: '' } }),
    ).toBe(1);
  });

  it('removes a report that was deleted from the cluster', async () => {
    const removed = loadReport('payments-worker').metadata;
    await kubectl.ok([
      'delete',
      'vulnerabilityreports.aquasecurity.github.io',
      '-n',
      String(removed.namespace),
      removed.name,
    ]);
    const outcome = await collector.sync.sync(clusterId, 'manual');
    expect(outcome).toMatchObject({ status: 'SUCCESS' });
    expect(outcome?.counters.reportsDeleted).toBe(1);
    expect(await reportCount()).toBe(NAMESPACED.length + CLUSTER_SCOPED.length - 1);
  });

  it('keeps stored data when the reader loses its permissions', async () => {
    const before = await reportCount();
    await kubectl.ok(['delete', 'clusterrolebinding', 'vulnfleet-reader']);
    try {
      await eventually(
        async () => (await canI('list', 'vulnerabilityreports.aquasecurity.github.io')) === 'no',
      );
      const outcome = await collector.sync.sync(clusterId, 'manual');
      expect(outcome?.status).toBe('FAILED');
      expect(outcome?.errorMessage).toMatch(/403/);
      expect(await reportCount()).toBe(before);
    } finally {
      await kubectl.ok(
        ['apply', '-f', '-'],
        readFileSync(repoFile('deploy/cluster-rbac/vulnfleet-reader.yaml'), 'utf8'),
      );
    }
  });

  it('rejects a server certificate that is not signed by the stored CA', async () => {
    const id = await collector.addCluster({
      name: 'kind-wrong-ca',
      apiUrl,
      token,
      caCertPem: loadTls('other-ca.crt'),
    });
    const outcome = await collector.sync.sync(id, 'manual');
    expect(outcome?.status).toBe('FAILED');
    expect(outcome?.errorMessage).toMatch(/certificate|TLS/i);
  });

  it('rejects an invalid token with 401', async () => {
    const id = await collector.addCluster({
      name: 'kind-bad-token',
      apiUrl,
      token: 'invalid-token-0123456789abcdef',
      caCertPem,
    });
    const outcome = await collector.sync.sync(id, 'manual');
    expect(outcome?.status).toBe('FAILED');
    expect(outcome?.errorMessage).toMatch(/401/);
  });

  it('never writes the token to logs or stored messages', async () => {
    expect(collector.logger.lines.join('\n')).not.toContain(token);
    const runs = await collector.prisma.syncRun.findMany();
    expect(JSON.stringify(runs)).not.toContain(token);
  });
});
