/**
 * Deterministic synthetic Trivy reports for load tests. Nothing here is real data:
 * CVE ids use the reserved 2099 range and images live under registry.example.com.
 */
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;
const NAMESPACES = ['payments', 'shop', 'search', 'identity', 'billing', 'data', 'edge', 'ops'];

export interface FleetSize {
  clusters: number;
  reportsPerCluster: number;
  vulnerabilitiesPerReport: number;
  /** Distinct CVEs in the whole fleet. */
  cvePool: number;
  /** Distinct images in the whole fleet. */
  imagePool: number;
}

/** Small, fast pseudo-random generator so every run produces the same fleet. */
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const cveId = (index: number) => `CVE-2099-${String(100000 + index)}`;

export function syntheticReports(size: FleetSize, cluster: number): unknown[] {
  const next = random(cluster * 7919 + 17);
  const pick = (count: number) => Math.floor(next() * count);
  const reports: unknown[] = [];
  for (let index = 0; index < size.reportsPerCluster; index += 1) {
    const namespace = NAMESPACES[index % NAMESPACES.length] ?? 'default';
    const image = pick(size.imagePool);
    const workload = `app-${String(index).padStart(4, '0')}`;
    // As in real fleets, an image has the same vulnerabilities wherever it runs.
    const first = Math.floor(random(image * 104729 + 3)() * size.cvePool);
    const vulnerabilities = Array.from({ length: size.vulnerabilitiesPerReport }, (_, offset) => {
      const cve = (first + offset * 13) % size.cvePool;
      const severity = SEVERITIES[cve % 5 === 4 && cve % 3 === 0 ? 4 : cve % 4] ?? 'LOW';
      const fixed = cve % 3 !== 0;
      return {
        vulnerabilityID: cveId(cve),
        resource: `lib-synthetic-${String(cve % 900)}`,
        installedVersion: `1.${String(cve % 17)}.0`,
        ...(fixed ? { fixedVersion: `1.${String(cve % 17)}.1` } : {}),
        severity,
        title: `Synthetic vulnerability ${String(cve)}`,
        primaryLink: `https://example.com/advisories/${cveId(cve)}`,
        score: Math.round((2 + (cve % 80) / 10) * 10) / 10,
        target: 'app',
        class: cve % 2 === 0 ? 'os-pkgs' : 'lang-pkgs',
        pkgType: cve % 2 === 0 ? 'debian' : 'npm',
        publishedDate: '2026-01-15T00:00:00Z',
        lastModifiedDate: '2026-02-01T00:00:00Z',
        description: `Synthetic description for load tests (${String(cve)}).`,
        links: [],
      };
    });
    const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0])) as Record<
      string,
      number
    >;
    for (const vulnerability of vulnerabilities)
      counts[vulnerability.severity] = (counts[vulnerability.severity] ?? 0) + 1;
    reports.push({
      apiVersion: 'aquasecurity.github.io/v1alpha1',
      kind: 'VulnerabilityReport',
      metadata: {
        name: `replicaset-${workload}-5d4c3b2a1-app`,
        namespace,
        uid: `00000000-0000-4000-8000-${String(cluster).padStart(4, '0')}${String(index).padStart(8, '0')}`,
        resourceVersion: '1',
        labels: {
          'trivy-operator.resource.kind': 'ReplicaSet',
          'trivy-operator.resource.name': `${workload}-5d4c3b2a1`,
          'trivy-operator.resource.namespace': namespace,
          'trivy-operator.container.name': 'app',
        },
      },
      report: {
        artifact: {
          repository: `synthetic/service-${String(image)}`,
          tag: `1.${String(image % 9)}.0`,
          digest: `sha256:${image.toString(16).padStart(64, '0')}`,
        },
        registry: { server: 'registry.example.com' },
        os: { family: 'debian', name: '12.9' },
        scanner: { name: 'Trivy', vendor: 'Aqua Security', version: '0.60.0' },
        summary: {
          criticalCount: counts['CRITICAL'],
          highCount: counts['HIGH'],
          mediumCount: counts['MEDIUM'],
          lowCount: counts['LOW'],
          unknownCount: counts['UNKNOWN'],
          noneCount: 0,
        },
        updateTimestamp: '2026-11-20T10:00:00Z',
        vulnerabilities,
      },
    });
  }
  return reports;
}
