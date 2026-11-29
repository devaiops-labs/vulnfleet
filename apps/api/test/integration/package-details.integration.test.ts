import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  findingListSchema,
  imageListSchema,
  imageSummarySchema,
  vulnerabilityDetailSchema,
  vulnerabilityListSchema,
} from '@vulnfleet/shared';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport } from '../helpers/fixtures.js';

/**
 * Package and version details end to end, from a real Trivy Operator report (EKS, ECR
 * image, RPM and Maven packages, empty "target"): collector -> database -> API -> CSV.
 */
describe('package details from a real report', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let cluster: string;
  const get = (path: string) => request(testApp.server).get(path);

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    collector = await createTestCollector(database.url);
    cluster = await collector.addCluster({ name: 'eks', apiUrl: kube.url, token: FAKE_TOKEN });
    kube.items.vulnerabilityreports = [loadReport('keycloak-ecr')];
    expect(await collector.sync.sync(cluster, 'manual')).toMatchObject({ status: 'SUCCESS' });
    testApp = await createTestApp(database.url);
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  it('returns installed and fixed versions, ecosystem, purl, dates, and OS per finding', async () => {
    const body = findingListSchema.parse(
      (await get('/api/v1/findings?sort=-score').expect(200)).body,
    );
    expect(body.total).toBe(6);
    expect(body.items[0]).toMatchObject({
      vulnerabilityId: 'CVE-2026-114938',
      severity: 'CRITICAL',
      score: 9.8,
      packageName: 'java-21-openjdk-headless',
      packageEcosystem: 'rpm',
      packagePurl:
        'pkg:rpm/redhat/java-21-openjdk-headless@21.0.13.0.9-1.2.el9?arch=x86_64&distro=redhat-9.9&epoch=1',
      installedVersion: '1:21.0.13.0.9-1.2.el9',
      fixedVersion: '1:21.0.13.1.2-1.2.el9',
      hasFix: true,
      target: null,
      primaryLink: 'https://avd.aquasec.com/nvd/cve-2026-114938',
      publishedAt: '2026-11-17T22:18:23.000Z',
      lastModifiedAt: '2026-11-24T18:23:19.000Z',
      os: 'redhat 9.9',
      scannedAt: '2026-11-28T21:37:50.000Z',
      image: '123456789012.dkr.ecr.us-east-1.amazonaws.com/example/keycloak:26.8.2',
    });
    const guava = body.items.find((f) => f.vulnerabilityId === 'CVE-2026-102554');
    expect(guava).toMatchObject({ packageEcosystem: 'maven', fixedVersion: '33.7.2' });
  });

  it('filters findings by fix availability', async () => {
    const withFix = findingListSchema.parse(
      (await get('/api/v1/findings?fixable=true').expect(200)).body,
    );
    expect(withFix.total).toBe(6);
    const withoutFix = findingListSchema.parse(
      (await get('/api/v1/findings?fixable=false').expect(200)).body,
    );
    expect(withoutFix.total).toBe(0);
  });

  it('summarizes packages and versions per vulnerability', async () => {
    const body = vulnerabilityListSchema.parse(
      (await get('/api/v1/vulnerabilities?q=CVE-2026-114938').expect(200)).body,
    );
    expect(body.items).toEqual([
      expect.objectContaining({
        id: 'CVE-2026-114938',
        fixable: true,
        packages: ['java-21-openjdk-headless'],
        packageCount: 1,
        installedVersions: ['1:21.0.13.0.9-1.2.el9'],
        fixedVersions: ['1:21.0.13.1.2-1.2.el9'],
        primaryLink: 'https://avd.aquasec.com/nvd/cve-2026-114938',
        publishedAt: '2026-11-17T22:18:23.000Z',
      }),
    ]);
  });

  it('lists the affected package and version pairs of a vulnerability', async () => {
    const body = vulnerabilityDetailSchema.parse(
      (await get('/api/v1/vulnerabilities/CVE-2026-102554').expect(200)).body,
    );
    expect(body.affectedPackages).toEqual([
      {
        packageName: 'com.google.guava:guava',
        packageEcosystem: 'maven',
        installedVersion: '33.6.0-jre',
        fixedVersion: '33.7.2',
        occurrences: 1,
        images: 1,
        clusters: 1,
      },
    ]);
    expect(body.lastModifiedAt).toBe('2026-10-09T18:17:01.000Z');
  });

  it('shows registry, digest, OS, and scanner per image', async () => {
    const body = imageListSchema.parse((await get('/api/v1/images').expect(200)).body);
    expect(body.items[0]).toMatchObject({
      registry: '123456789012.dkr.ecr.us-east-1.amazonaws.com',
      repository: 'example/keycloak',
      tag: '26.8.2',
      digest: 'sha256:9a535ae7a4286e5e0f2aa4cbf1a8abdab2cffdef8281506bf3cf9573a661739a',
      os: 'redhat 9.9',
      osEosl: false,
      scanner: 'Trivy 0.69.3',
      scannedAt: '2026-11-28T21:37:50.000Z',
    });
    expect(body.items[0]?.totals).toMatchObject({ occurrences: 6, fixable: 6 });
  });

  it("returns one image by id, only within the caller's scope", async () => {
    const list = imageListSchema.parse((await get('/api/v1/images').expect(200)).body);
    const id = list.items[0]?.id ?? '';
    const image = imageSummarySchema.parse((await get(`/api/v1/images/${id}`).expect(200)).body);
    expect(image).toMatchObject({ repository: 'example/keycloak', tag: '26.8.2' });
    expect(image.totals.bySeverity).toMatchObject({ CRITICAL: 1, HIGH: 5 });

    const grants = (value: string) => ({ 'X-Vulnfleet-Dev-Grants': value });
    await request(testApp.server)
      .get(`/api/v1/images/${id}`)
      .set(grants(`${cluster}/identity`))
      .expect(200);
    // Another namespace: the image exists, but not for this caller.
    await request(testApp.server)
      .get(`/api/v1/images/${id}`)
      .set(grants(`${cluster}/payments`))
      .expect(404);
    await get('/api/v1/images/00000000-0000-4000-8000-000000000000').expect(404);
    await get('/api/v1/images/not-a-uuid').expect(404);
  });

  it('exports the version columns to CSV', async () => {
    const response = await get('/api/v1/findings/export.csv?q=guava').expect(200);
    const [header, row] = response.text
      .replace(/^\uFEFF/, '')
      .trim()
      .split('\r\n');
    const columns = header?.split(',') ?? [];
    const values = Object.fromEntries(columns.map((name, i) => [name, row?.split(',')[i]]));
    expect(values).toMatchObject({
      package: 'com.google.guava:guava',
      ecosystem: 'maven',
      package_purl: 'pkg:maven/com.google.guava/guava@33.6.0-jre',
      installed_version: '33.6.0-jre',
      fixed_version: '33.7.2',
      fix_available: 'yes',
      published_at: '2026-10-09T16:17:20.000Z',
      os: 'redhat 9.9',
    });
  });

  it('backfills package URLs of reports stored before the column existed', async () => {
    // What the migration leaves behind: no purls, and an empty content hash.
    const sql = await sqlClient(database.url);
    try {
      await sql.query('UPDATE findings SET "packagePurl" = NULL');
      await sql.query(`UPDATE vulnerability_reports SET "contentHash" = ''`);
      expect(await collector.sync.sync(cluster, 'manual')).toMatchObject({ status: 'SUCCESS' });
      const { rows } = await sql.query<{ missing: number }>(
        'SELECT COUNT(*)::int AS missing FROM findings WHERE "packagePurl" IS NULL',
      );
      expect(rows[0]?.missing).toBe(0);
    } finally {
      await sql.end();
    }
  });
});
