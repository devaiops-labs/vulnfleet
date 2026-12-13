import { gunzipSync } from 'node:zlib';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  sbomComponentListSchema,
  sbomImageListSchema,
  sbomImageSchema,
  sbomOverviewSchema,
  sbomStatusResponseSchema,
} from '@vulnfleet/shared';
import { binaryBody, pdfText } from '../helpers/pdf-text.js';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { countEverySeverity, createTestDatabase } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport } from '../helpers/fixtures.js';

const DIGEST_API = `sha256:${'1'.repeat(64)}`;

/**
 * Data: cluster "alpha" has the SBOMs of payments-api and payments-worker (one image),
 * shop-frontend (nginx), and a node; plus a vulnerability report of payments-api with the
 * same digest, so components can be matched to findings. Cluster "bravo" has the nginx SBOM
 * only and no SBOM RBAC for its cluster-scoped reports.
 */
describe('SBOM API and AccessScope', () => {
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
  const components = async (query: string, headers: Record<string, string> = {}) =>
    sbomComponentListSchema.parse(
      (await get(`/api/v1/sbom/components${query}`, headers).expect(200)).body,
    );

  beforeAll(async () => {
    database = await createTestDatabase();
    await countEverySeverity(database.url);
    await kube.start();
    collector = await createTestCollector(database.url);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    bravo = await collector.addCluster({ name: 'bravo', apiUrl: kube.url, token: FAKE_TOKEN });
    gamma = await collector.addCluster({ name: 'gamma', apiUrl: kube.url, token: FAKE_TOKEN });

    const vulnerable = loadReport('payments-api') as unknown as {
      report: {
        artifact: { digest: string };
        registry?: { server: string };
        vulnerabilities: Record<string, unknown>[];
      };
    };
    vulnerable.report.artifact.digest = DIGEST_API;
    vulnerable.report.vulnerabilities.push({
      vulnerabilityID: 'CVE-2099-0100',
      resource: 'org.example:jackson-core',
      installedVersion: '2.17.0',
      severity: 'HIGH',
    });
    kube.items.vulnerabilityreports = [vulnerable];
    kube.items.sbomreports = [
      loadReport('sbom-payments-api'),
      loadReport('sbom-payments-worker'),
      loadReport('sbom-shop-frontend'),
    ];
    kube.items.clustersbomreports = [loadReport('sbom-cluster-node')];
    expect((await collector.sync.sync(alpha, 'manual'))?.sbom?.status).toBe('AVAILABLE');

    kube.items.sbomreports = [loadReport('sbom-shop-frontend')];
    kube.items.clustersbomreports = [];
    expect((await collector.sync.sync(bravo, 'manual'))?.sbom?.status).toBe('AVAILABLE');

    kube.sbomForbidden = true;
    expect((await collector.sync.sync(gamma, 'manual'))?.sbom?.status).toBe('UNAVAILABLE');
    testApp = await createTestApp(database.url);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  it('reports the SBOM state of every cluster in scope', async () => {
    const status = sbomStatusResponseSchema.parse(
      (await get('/api/v1/sbom/status').expect(200)).body,
    );
    expect(status.enabled).toBe(true);
    expect(status.clusters.map((c) => [c.name, c.status, c.reports])).toEqual([
      ['alpha', 'AVAILABLE', 4],
      ['bravo', 'AVAILABLE', 1],
      ['gamma', 'UNAVAILABLE', 0],
    ]);
    expect(status.clusters[2]?.error).toMatch(/forbidden/i);
    const restricted = sbomStatusResponseSchema.parse(
      (await get('/api/v1/sbom/status', as(`${bravo}/shop`)).expect(200)).body,
    );
    expect(restricted.clusters.map((c) => c.name)).toEqual(['bravo']);
  });

  it('summarizes components, types, licenses, and the most used components', async () => {
    const overview = sbomOverviewSchema.parse(
      (await get('/api/v1/sbom/overview').expect(200)).body,
    );
    // payments-api (7 components, shared by 2 workloads), nginx (4), node (1).
    expect(overview.totals).toEqual({
      images: 3,
      workloads: 5,
      clusters: 2,
      components: 12,
      uniqueComponents: 11,
      licenses: 5,
    });
    expect(overview.byEcosystem[0]).toMatchObject({ components: expect.any(Number) });
    expect(overview.largestImages.map((image) => image.components)).toEqual([7, 4, 1]);
    expect(overview.byType[0]).toEqual({ type: 'library', components: 9 });
    expect(overview.byLicense[0]).toEqual({ license: 'Apache-2.0', components: 4 });
    expect(overview.withoutLicense).toBe(3);
    expect(overview.topComponents[0]).toMatchObject({ name: 'libsample', images: 2, versions: 1 });
    expect(overview.topComponents.some((c) => c.name === 'alpine')).toBe(false);

    const one = sbomOverviewSchema.parse(
      (await get(`/api/v1/sbom/overview?clusterId=${bravo}`).expect(200)).body,
    );
    expect(one.totals).toMatchObject({ images: 1, workloads: 1, components: 4 });
  });

  it('lists components with search, filters, and the vulnerabilities of each', async () => {
    const all = await components('?pageSize=200');
    expect(all.total).toBe(12);
    const libexample = all.items.find((c) => c.name === 'libexample');
    expect(libexample).toMatchObject({
      version: '1.0.0',
      ecosystem: 'apk',
      licenses: ['MIT'],
      image: 'registry.example.com/acme/payments-api:1.4.2',
      digest: DIGEST_API,
      workloads: 2,
      clusters: 1,
      vulnerabilities: 1,
    });
    // maven "group:name" in the finding matches the component's group and name.
    expect(all.items.find((c) => c.name === 'jackson-core')?.vulnerabilities).toBe(1);
    // Same package and version in another image (nginx) has no finding there.
    const libsample = all.items.filter((c) => c.name === 'libsample');
    expect(libsample.map((c) => c.vulnerabilities).sort()).toEqual([0, 1]);

    expect((await components('?q=jackson')).items.map((c) => c.name)).toEqual(['jackson-core']);
    expect((await components('?q=pkg:npm')).total).toBe(2);
    expect((await components('?type=operating-system')).items.map((c) => c.name).sort()).toEqual([
      'alpine',
      'debian',
    ]);
    expect((await components('?license=MIT')).total).toBe(2);
    expect((await components('?license=(none)')).total).toBe(3);
    expect((await components('?ecosystem=maven')).total).toBe(1);
    const vulnerable = await components('?vulnerable=true&pageSize=200');
    expect(vulnerable.items.map((c) => c.name).sort()).toEqual([
      'jackson-core',
      'libexample',
      'libsample',
      'openssl-synthetic',
    ]);
    expect((await components('?vulnerable=false')).total).toBe(8);
    expect((await components('?sort=-name&pageSize=1')).items[0]?.name).toBe('utils');
    await get('/api/v1/sbom/components?sort=bogus').expect(400);
  });

  it('filters components by image, including another image id with the same digest', async () => {
    const images = sbomImageListSchema.parse((await get('/api/v1/sbom/images').expect(200)).body);
    const api = images.items.find((i) => i.repository === 'acme/payments-api');
    if (!api) throw new Error('missing image');
    expect((await components(`?imageId=${api.id}`)).total).toBe(7);
    // Another tag of the same digest is the same content: same SBOM.
    const otherTag = await collector.prisma.image.create({
      data: {
        id: crypto.randomUUID(),
        registry: 'mirror.example.com',
        repository: 'acme/payments-api',
        tag: 'stable',
        digest: DIGEST_API,
      },
    });
    expect((await components(`?imageId=${otherTag.id}`)).total).toBe(7);
  });

  it('lists images with an SBOM and returns one, with its CycloneDX download', async () => {
    const images = sbomImageListSchema.parse((await get('/api/v1/sbom/images').expect(200)).body);
    expect(images.total).toBe(3);
    const api = images.items[0];
    expect(api).toMatchObject({
      repository: 'acme/payments-api',
      os: 'alpine 3.20.1',
      components: 7,
      licenses: 4,
      workloads: 2,
      specVersion: '1.5',
      scanner: 'Trivy 0.69.3',
    });
    if (!api) throw new Error('missing image');
    expect((await get('/api/v1/sbom/images?q=nginx').expect(200)).body).toMatchObject({ total: 1 });
    const one = sbomImageSchema.parse(
      (await get(`/api/v1/sbom/images/${api.id}`).expect(200)).body,
    );
    expect(one.id).toBe(api.id);
    await get('/api/v1/sbom/images/6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f').expect(404);
    await get('/api/v1/sbom/images/not-a-uuid').expect(404);

    const download = await get(`/api/v1/sbom/images/${api.id}/cyclonedx.json`)
      .buffer(true)
      .parse((res, done) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          done(null, Buffer.concat(chunks));
        });
      })
      .expect(200);
    expect(download.headers['content-type']).toMatch(/application\/vnd\.cyclonedx\+json/);
    expect(download.headers['content-disposition']).toBe(
      'attachment; filename="payments-api-1.4.2.cdx.json"',
    );
    const bom = JSON.parse((download.body as Buffer).toString('utf8')) as {
      bomFormat: string;
      components: unknown[];
    };
    expect(bom.bomFormat).toBe('CycloneDX');
    // As reported: the repeated and nameless entries are still there.
    expect(bom.components).toHaveLength(9);
    const stored = await collector.prisma.imageSbom.findFirstOrThrow({
      where: { imageKey: DIGEST_API },
    });
    expect(gunzipSync(stored.bomGzip).length).toBe(stored.bomBytes);
    const audit = await collector.prisma.auditEvent.findFirst({
      where: { action: 'sbom.downloaded' },
    });
    expect(audit?.targetId).toBe(api.id);
  });

  it('exports components as CSV with the same filters, and audits it', async () => {
    const response = await get('/api/v1/sbom/components/export.csv?q=lib').expect(200);
    expect(response.headers['content-type']).toMatch(/text\/csv/);
    const lines = response.text.trim().split('\r\n');
    expect(lines[0]).toBe(
      'component,group,version,type,ecosystem,purl,licenses,image,digest,workloads,clusters,vulnerabilities',
    );
    expect(lines).toHaveLength(1 + 3);
    expect(lines.some((line) => line.startsWith('libexample,,1.0.0,library,apk,'))).toBe(true);
    expect(await collector.prisma.auditEvent.count({ where: { action: 'sbom.exported' } })).toBe(1);
  });

  it('refuses exports above EXPORT_MAX_ROWS', async () => {
    const small = await createTestApp(database.url, { EXPORT_MAX_ROWS: '2' });
    try {
      await request(small.server).get('/api/v1/sbom/components/export.csv').expect(422);
    } finally {
      await small.app.close();
    }
  });

  it('shows a restricted user only the SBOMs of their namespaces', async () => {
    const shopOnly = as(`${bravo}/shop`);
    const overview = sbomOverviewSchema.parse(
      (await get('/api/v1/sbom/overview', shopOnly).expect(200)).body,
    );
    expect(overview.totals).toMatchObject({ images: 1, workloads: 1, components: 4 });
    const list = await components('?pageSize=200', shopOnly);
    expect(list.items.every((c) => c.image.includes('nginx'))).toBe(true);
    // Workloads and clusters count only what is in scope.
    expect(list.items[0]).toMatchObject({ workloads: 1, clusters: 1 });
    const images = sbomImageListSchema.parse(
      (await get('/api/v1/sbom/images', as(`${alpha}/payments`)).expect(200)).body,
    );
    expect(images.items.map((i) => i.repository)).toEqual(['acme/payments-api']);
    // The node's SBOM needs a whole-cluster grant.
    const node = await collector.prisma.imageSbom.findFirstOrThrow({
      where: { image: { repository: 'kube-proxy' } },
    });
    await get(`/api/v1/sbom/images/${node.imageId}`, as(`${alpha}/payments`)).expect(404);
    await get(`/api/v1/sbom/images/${node.imageId}/cyclonedx.json`, as(`${alpha}/payments`)).expect(
      404,
    );
    await get(`/api/v1/sbom/images/${node.imageId}`, as(alpha)).expect(200);
    const none = sbomOverviewSchema.parse(
      (await get('/api/v1/sbom/overview', as('none')).expect(200)).body,
    );
    expect(none.totals.components).toBe(0);
  });

  it('leaves excluded namespaces out once the policy is applied', async () => {
    await collector.prisma.namespaceExclusion.create({
      data: { id: crypto.randomUUID(), clusterId: null, namespace: 'shop' },
    });
    try {
      await collector.sync.applyPolicy(alpha);
      await collector.sync.applyPolicy(bravo);
      const overview = sbomOverviewSchema.parse(
        (await get('/api/v1/sbom/overview').expect(200)).body,
      );
      expect(overview.totals).toMatchObject({ images: 2, workloads: 3 });
    } finally {
      await collector.prisma.namespaceExclusion.deleteMany();
      await collector.sync.applyPolicy(alpha);
      await collector.sync.applyPolicy(bravo);
    }
  });

  it('downloads the complete SBOM of one namespace as a PDF, and audits it', async () => {
    const pdf = (query: string, headers: Record<string, string> = {}) =>
      get(`/api/v1/sbom/report.pdf${query}`, headers).buffer(true).parse(binaryBody);
    // A cluster and a namespace are both required.
    await pdf('').expect(400);
    await pdf(`?clusterId=${alpha}`).expect(400);
    await pdf('?namespace=payments').expect(400);

    const payments = await pdf(`?clusterId=${alpha}&namespace=payments`).expect(200);
    expect(payments.headers['content-type']).toBe('application/pdf');
    expect(payments.headers['content-disposition']).toMatch(
      /^attachment; filename="vulnfleet-sbom-payments-\d{4}-\d{2}-\d{2}\.pdf"$/,
    );
    const text = pdfText(payments.body as Buffer);
    for (const expected of [
      'Software bill of materials',
      'payments',
      'Images and workloads',
      'payments-api',
      'payments-worker',
      // Every component of the image, with its package URL.
      'jackson-core',
      'openssl-synthetic',
      'utils',
      'pkg:',
    ]) {
      expect(text).toContain(expected);
    }
    // Only this namespace: the shop image is not in it.
    expect(text).not.toContain('left-pad-synthetic');

    // Cluster-scoped reports ('' namespace) of the same cluster.
    const nodes = await pdf(`?clusterId=${alpha}&namespace=`).expect(200);
    expect(pdfText(nodes.body as Buffer)).toContain('Cluster-scoped resources');

    // Outside the scope: the cluster is not found; a namespace without access is empty.
    await pdf(`?clusterId=${bravo}&namespace=shop`, as(`${alpha}/shop`)).expect(404);
    const hidden = await pdf(`?clusterId=${alpha}&namespace=payments`, as(`${alpha}/shop`)).expect(
      200,
    );
    expect(pdfText(hidden.body as Buffer)).not.toContain('jackson-core');
    expect(pdfText(hidden.body as Buffer)).toContain('No SBOM reports in this namespace yet.');

    const audit = await collector.prisma.auditEvent.findFirst({
      where: { action: 'report.downloaded', targetType: 'sbom' },
      orderBy: { occurredAt: 'asc' },
    });
    expect(audit?.details).toMatchObject({ format: 'pdf', namespace: 'payments', images: 1 });
  });

  it('refuses an SBOM PDF above EXPORT_MAX_ROWS', async () => {
    const small = await createTestApp(database.url, { EXPORT_MAX_ROWS: '3' });
    try {
      await request(small.server)
        .get(`/api/v1/sbom/report.pdf?clusterId=${alpha}&namespace=payments`)
        .expect(422);
    } finally {
      await small.app.close();
    }
  });

  it('answers 404 on every SBOM route but status when SBOM is disabled', async () => {
    const off = await createTestApp(database.url, { SBOM_ENABLED: 'false' });
    try {
      const status = sbomStatusResponseSchema.parse(
        (await request(off.server).get('/api/v1/sbom/status').expect(200)).body,
      );
      expect(status).toEqual({ enabled: false, clusters: [] });
      for (const path of [
        '/api/v1/sbom/overview',
        '/api/v1/sbom/report.pdf?clusterId=00000000-0000-4000-8000-000000000000&namespace=payments',
        '/api/v1/sbom/components',
        '/api/v1/sbom/components/export.csv',
        '/api/v1/sbom/images',
      ]) {
        await request(off.server).get(path).expect(404);
      }
    } finally {
      await off.app.close();
    }
  });
});
