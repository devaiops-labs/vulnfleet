import type { Page } from '@playwright/test';
import { DEFAULT_BRANDING } from '@vulnfleet/shared';

/**
 * These tests exercise the production web build (nginx, CSP, deep links, charts) with the
 * API mocked in the browser, signed in as a platform admin: the compose database has no
 * clusters. The API and AccessScope are covered by the integration tests against
 * PostgreSQL; real sign-in is covered by auth.spec.ts.
 */
export const ALPHA = '00000000-0000-4000-8000-00000000000a';
const counts = (c: number, h: number, m: number, l: number, u = 0) => ({
  CRITICAL: c,
  HIGH: h,
  MEDIUM: m,
  LOW: l,
  UNKNOWN: u,
});
const totals = {
  occurrences: 12,
  uniqueVulnerabilities: 9,
  fixable: 7,
  bySeverity: counts(3, 4, 3, 1, 1),
};
const today = new Date().toISOString().slice(0, 10);
const cluster = {
  id: ALPHA,
  name: 'alpha',
  displayName: 'Alpha production',
  lastSuccessfulSyncAt: new Date().toISOString(),
  lastSyncStatus: 'SUCCESS',
  stale: false,
  reports: 6,
  namespaces: 2,
  totals,
};
const finding = {
  id: '1',
  clusterId: ALPHA,
  clusterName: 'alpha',
  namespace: 'payments',
  resourceKind: 'ReplicaSet',
  resourceName: 'payments-api-7d9f8b6c5',
  containerName: 'api',
  imageId: '00000000-0000-4000-8000-0000000000aa',
  image: 'registry.example.com/acme/payments-api:1.4.2',
  vulnerabilityId: 'CVE-2099-0001',
  title: '<img src=x onerror=alert(1)>',
  severity: 'CRITICAL',
  score: 9.8,
  packageName: 'libexample',
  packageEcosystem: 'deb',
  packagePurl: 'pkg:deb/debian/libexample@1.0.0',
  installedVersion: '1.0.0',
  fixedVersion: '1.0.1',
  hasFix: true,
  target: null,
  primaryLink: null,
  publishedAt: '2026-11-17T22:18:23.000Z',
  lastModifiedAt: '2026-11-24T18:23:19.000Z',
  os: 'debian 13.2',
  scannedAt: new Date().toISOString(),
};
const KEYCLOAK_IMAGE = '00000000-0000-4000-8000-0000000000bb';
/** Shaped after a real Trivy Operator report from EKS (anonymized). */
const keycloakFindings = [
  {
    ...finding,
    id: '2',
    namespace: 'identity',
    resourceName: 'keycloak-6b8f9c7d5',
    containerName: 'keycloak',
    imageId: KEYCLOAK_IMAGE,
    image: '123456789012.dkr.ecr.us-east-1.amazonaws.com/example/keycloak:26.8.2',
    vulnerabilityId: 'CVE-2026-114938',
    title:
      'OpenJDK: OpenJDK: remote code execution via memory corruption on x86-64 systems with AVX-512 VBMI',
    packageName: 'java-21-openjdk-headless',
    packageEcosystem: 'rpm',
    packagePurl:
      'pkg:rpm/redhat/java-21-openjdk-headless@21.0.13.0.9-1.2.el9?arch=x86_64&distro=redhat-9.9&epoch=1',
    installedVersion: '1:21.0.13.0.9-1.2.el9',
    fixedVersion: '1:21.0.13.1.2-1.2.el9',
    primaryLink: 'https://avd.aquasec.com/nvd/cve-2026-114938',
    os: 'redhat 9.9',
  },
  {
    ...finding,
    id: '3',
    severity: 'HIGH',
    score: 7.5,
    namespace: 'identity',
    resourceName: 'keycloak-6b8f9c7d5',
    containerName: 'keycloak',
    imageId: KEYCLOAK_IMAGE,
    image: '123456789012.dkr.ecr.us-east-1.amazonaws.com/example/keycloak:26.8.2',
    vulnerabilityId: 'CVE-2026-102554',
    title:
      'com.google.guava/guava: Google Guava: Denial of Service via unthrottled memory allocation during deserialization',
    packageName: 'com.google.guava:guava',
    packageEcosystem: 'maven',
    packagePurl: 'pkg:maven/com.google.guava/guava@33.6.0-jre',
    installedVersion: '33.6.0-jre',
    fixedVersion: null,
    hasFix: false,
    publishedAt: '2026-10-09T16:17:20.000Z',
    os: 'redhat 9.9',
  },
];
const keycloakImage = {
  id: KEYCLOAK_IMAGE,
  reference: '123456789012.dkr.ecr.us-east-1.amazonaws.com/example/keycloak:26.8.2',
  registry: '123456789012.dkr.ecr.us-east-1.amazonaws.com',
  repository: 'example/keycloak',
  tag: '26.8.2',
  digest: 'sha256:9a535ae7a4286e5e0f2aa4cbf1a8abdab2cffdef8281506bf3cf9573a661739a',
  os: 'redhat 9.9',
  osEosl: false,
  scanner: 'Trivy 0.69.3',
  scannedAt: new Date().toISOString(),
  workloads: 1,
  clusters: 1,
  totals: {
    occurrences: 6,
    uniqueVulnerabilities: 6,
    fixable: 6,
    bySeverity: counts(1, 5, 0, 0),
  },
};
const vulnerability = {
  id: 'CVE-2026-114938',
  title: keycloakFindings[0]?.title ?? null,
  severity: 'CRITICAL',
  score: 9.8,
  fixable: true,
  occurrences: 3,
  clusters: 1,
  namespaces: 1,
  images: 1,
  packages: ['java-21-openjdk-headless'],
  packageCount: 1,
  installedVersions: ['1:21.0.13.0.9-1.2.el9'],
  fixedVersions: ['1:21.0.13.1.2-1.2.el9'],
  primaryLink: 'https://avd.aquasec.com/nvd/cve-2026-114938',
  publishedAt: '2026-11-17T22:18:23.000Z',
};

const ME = {
  id: '00000000-0000-4000-8000-0000000000ad',
  username: 'admin',
  displayName: 'Ada Admin',
  email: null,
  provider: 'local',
  isPlatformAdmin: true,
  mustChangePassword: false,
};

const RESPONSES: Record<string, unknown> = {
  '/api/v1/branding': DEFAULT_BRANDING,
  '/api/v1/auth/me': ME,
  '/api/v1/auth/config': { mode: 'session', localLogin: true, oidc: null },
  '/api/v1/overview': {
    totals,
    reports: 6,
    images: 5,
    clusters: [cluster],
    topNamespaces: [
      {
        clusterId: ALPHA,
        clusterName: 'alpha',
        namespace: 'payments',
        occurrences: 12,
        bySeverity: counts(3, 4, 3, 1, 1),
      },
    ],
  },
  [`/api/v1/images/${KEYCLOAK_IMAGE}`]: keycloakImage,
  '/api/v1/images': {
    items: [
      {
        id: KEYCLOAK_IMAGE,
        reference: '123456789012.dkr.ecr.us-east-1.amazonaws.com/example/keycloak:26.8.2',
        registry: '123456789012.dkr.ecr.us-east-1.amazonaws.com',
        repository: 'example/keycloak',
        tag: '26.8.2',
        digest: 'sha256:9a535ae7a4286e5e0f2aa4cbf1a8abdab2cffdef8281506bf3cf9573a661739a',
        os: 'redhat 9.9',
        osEosl: false,
        scanner: 'Trivy 0.69.3',
        scannedAt: new Date().toISOString(),
        workloads: 1,
        clusters: 1,
        totals: {
          occurrences: 6,
          uniqueVulnerabilities: 6,
          fixable: 6,
          bySeverity: counts(1, 5, 0, 0),
        },
      },
    ],
    page: 1,
    pageSize: 5,
    total: 1,
  },
  '/api/v1/vulnerabilities': {
    items: [
      vulnerability,
      {
        ...vulnerability,
        id: 'CVE-2026-102554',
        title: keycloakFindings[1]?.title ?? null,
        severity: 'HIGH',
        score: 7.5,
        fixable: false,
        occurrences: 1,
        packages: ['com.google.guava:guava'],
        installedVersions: ['33.6.0-jre'],
        fixedVersions: [],
        publishedAt: '2026-10-09T16:17:20.000Z',
      },
    ],
    page: 1,
    pageSize: 50,
    total: 2,
  },
  '/api/v1/vulnerabilities/CVE-2026-114938': {
    ...vulnerability,
    description: null,
    lastModifiedAt: '2026-11-24T18:23:19.000Z',
    affected: [
      {
        clusterId: ALPHA,
        clusterName: 'alpha',
        namespace: 'identity',
        occurrences: 3,
        images: 1,
        fixable: true,
      },
    ],
    affectedPackages: [
      {
        packageName: 'java-21-openjdk-headless',
        packageEcosystem: 'rpm',
        installedVersion: '1:21.0.13.0.9-1.2.el9',
        fixedVersion: '1:21.0.13.1.2-1.2.el9',
        occurrences: 3,
        images: 1,
        clusters: 1,
      },
    ],
  },
  [`/api/v1/clusters/${ALPHA}`]: {
    cluster,
    namespaces: [
      { clusterId: ALPHA, namespace: '', reports: 1, images: 1, totals },
      { clusterId: ALPHA, namespace: 'payments', reports: 5, images: 4, totals },
    ],
  },
  '/api/v1/trends': {
    from: today,
    to: today,
    points: [
      {
        date: today,
        occurrences: 12,
        fixable: 7,
        uniqueVulnerabilities: 9,
        bySeverity: counts(3, 4, 3, 1, 1),
      },
    ],
  },
  '/api/v1/settings/vulnerabilities': {
    severities: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'],
    activeSuppressions: 0,
    namespaceExclusions: 0,
    updatedAt: null,
  },
  '/api/v1/images/totals': { images: 2, workloads: 3, totals },
  '/api/v1/sbom/status': { enabled: false, clusters: [] },
  '/api/v1/secrets/status': { enabled: false, clusters: [] },
  '/api/v1/config-audit/status': { enabled: false, clusters: [] },
  '/api/v1/settings/email': { enabled: false, allowedDomains: [] },
  '/api/v1/vulnerabilities/totals': {
    uniqueVulnerabilities: 9,
    bySeverity: counts(3, 4, 3, 1, 1),
    fixable: 7,
    occurrences: 12,
  },
  '/api/v1/filter-options': {
    clusters: [{ id: ALPHA, name: 'alpha', displayName: 'Alpha production' }],
    namespaces: [{ clusterId: ALPHA, namespace: 'payments' }],
  },
  '/api/v1/findings': {
    items: [finding, ...keycloakFindings],
    page: 1,
    pageSize: 50,
    total: 3,
  },
};

export async function mockDashboardApi(page: Page): Promise<string[]> {
  const requested: string[] = [];
  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url());
    requested.push(url.pathname + url.search);
    const body = RESPONSES[url.pathname];
    await route.fulfill({
      status: body ? 200 : 404,
      contentType: 'application/json',
      body: JSON.stringify(body ?? { type: 'about:blank', title: 'Not Found', status: 404 }),
    });
  });
  return requested;
}
