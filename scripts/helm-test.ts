#!/usr/bin/env node
// Tests the Helm chart without a cluster: helm lint, rendering with the CI values,
// invariants on the rendered manifests (security context, no Secrets, network policies),
// the bundled PostgreSQL (postgresql.enabled), the SBOM settings, values that must be refused, and Kubernetes schema validation when kubeconform is on PATH.
//
// Uses a local `helm` when available, otherwise the pinned alpine/helm image via docker.
// Never talks to a cluster: no kubeconfig is read.
//
// Usage: pnpm test:helm
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse, parseAllDocuments } from 'yaml';

const HELM_IMAGE =
  'alpine/helm:4.3.3@sha256:7a67b35df96f2ebc295072d4748a82853224c8ea70eed5aaddc107482d0589ba';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const chart = join(root, 'deploy', 'helm', 'vulnfleet');
// A bare YAML version such as `1.0` parses as a number: keep the String() conversion.
const appVersion = String(
  (parse(readFileSync(join(chart, 'Chart.yaml'), 'utf8')) as { appVersion: unknown }).appVersion,
);
// Network policies are off by default: the minimal checks turn them on with a database and
// one cluster API range.
const minimalPolicies = [
  '--set',
  'networkPolicy.enabled=true',
  '--set',
  'networkPolicy.database.to[0].ipBlock.cidr=10.20.0.5/32',
  '--set',
  'networkPolicy.clusterApis.to[0].ipBlock.cidr=10.30.0.0/16',
];

type Manifest = {
  kind: string;
  metadata: { name: string; annotations?: Record<string, string> };
} & Record<string, unknown>;
type Json = Record<string, unknown>;

const localHelm = !spawnSync('helm', ['version', '--short'], { stdio: 'ignore' }).error;

function helm(args: string[]): { status: number; stdout: string; stderr: string } {
  const command = localHelm ? 'helm' : 'docker';
  const fullArgs = localHelm
    ? [...args.map((arg) => arg.replace('@chart', chart))]
    : [
        'run',
        '--rm',
        '--network',
        'none',
        '-v',
        `${chart}:/chart:ro`,
        '-w',
        '/chart',
        HELM_IMAGE,
        ...args.map((arg) => arg.replace(`@chart`, '/chart').replace(chart, '/chart')),
      ];
  const result = spawnSync(command, fullArgs, {
    encoding: 'utf8',
    env: { ...process.env, KUBECONFIG: '/dev/null' },
  });
  if (result.error) throw result.error;
  return { status: result.status ?? 1, stdout: result.stdout, stderr: result.stderr };
}

function render(valuesFile: string, extra: string[] = []): Manifest[] {
  const result = helm([
    'template',
    'vf',
    '@chart',
    '--namespace',
    'vulnfleet',
    '-f',
    `@chart/ci/${valuesFile}`,
    ...extra,
  ]);
  assert.equal(result.status, 0, `helm template failed:\n${result.stderr}`);
  return parseAllDocuments(result.stdout)
    .map((document) => document.toJSON() as Manifest | null)
    .filter((manifest): manifest is Manifest => manifest !== null);
}

function refuses(description: string, extra: string[], message: RegExp): void {
  const result = helm([
    'template',
    'vf',
    '@chart',
    '-f',
    '@chart/ci/minimal-values.yaml',
    ...extra,
  ]);
  assert.notEqual(result.status, 0, `expected the chart to refuse: ${description}`);
  assert.match(result.stderr, message, `unexpected error for: ${description}\n${result.stderr}`);
  pass(`refuses ${description}`);
}

let passed = 0;
function pass(name: string): void {
  passed += 1;
  console.log(`  ok  ${name}`);
}

const get = (value: unknown, ...path: string[]): unknown =>
  path.reduce<unknown>((current, key) => (current as Json | undefined)?.[key], value);

function podSpecOf(manifest: Manifest): Json {
  return get(manifest, 'spec', 'template', 'spec') as Json;
}

const WORKLOAD_KINDS = ['Deployment', 'StatefulSet', 'Job'];

function checkWorkloads(manifests: Manifest[], label: string, bundledDatabase = false): void {
  const workloads = manifests.filter((m) => WORKLOAD_KINDS.includes(m.kind));
  assert.equal(
    workloads.length,
    bundledDatabase ? 5 : 4,
    'web, api, collector deployments, the migrate job (and the PostgreSQL StatefulSet)',
  );
  for (const workload of workloads) {
    const name = `${workload.kind}/${workload.metadata.name}`;
    const pod = podSpecOf(workload);
    assert.equal(pod['automountServiceAccountToken'], false, `${name}: no service account token`);
    assert.equal(get(pod, 'securityContext', 'runAsNonRoot'), true, `${name}: runAsNonRoot`);
    assert.equal(
      get(pod, 'securityContext', 'seccompProfile', 'type'),
      'RuntimeDefault',
      `${name}: seccomp`,
    );
    assert.equal(typeof get(pod, 'securityContext', 'runAsUser'), 'number', `${name}: numeric UID`);
    const containers = [
      ...((pod['initContainers'] as Json[] | undefined) ?? []),
      ...(pod['containers'] as Json[]),
    ];
    for (const container of containers) {
      const context = container['securityContext'] as Json;
      assert.equal(context['readOnlyRootFilesystem'], true, `${name}: read-only root filesystem`);
      assert.equal(context['allowPrivilegeEscalation'], false, `${name}: no privilege escalation`);
      assert.deepEqual(
        get(context, 'capabilities', 'drop'),
        ['ALL'],
        `${name}: drops all capabilities`,
      );
      assert.ok(get(container, 'resources', 'requests', 'memory'), `${name}: memory request`);
      assert.ok(get(container, 'resources', 'limits', 'memory'), `${name}: memory limit`);
      assert.ok(get(container, 'resources', 'limits', 'cpu'), `${name}: cpu limit`);
      if (workload.kind !== 'Job') {
        assert.ok(container['livenessProbe'], `${name}: liveness probe`);
        assert.ok(container['readinessProbe'], `${name}: readiness probe`);
      }
      for (const variable of (container['env'] as Json[] | undefined) ?? []) {
        // With the bundled PostgreSQL, DATABASE_URL is a value that references the password
        // from the Secret ($(DATABASE_PASSWORD)), never the password itself.
        if (bundledDatabase && variable['name'] === 'DATABASE_URL') {
          assert.match(
            String(variable['value']),
            /^postgresql:\/\/vulnfleet:\$\(DATABASE_PASSWORD\)@vf-vulnfleet-postgresql\.vulnfleet\.svc:5432\/vulnfleet$/,
            `${name}: DATABASE_URL points to the bundled PostgreSQL`,
          );
          continue;
        }
        if (
          [
            'DATABASE_URL',
            'DATABASE_PASSWORD',
            'POSTGRES_PASSWORD',
            'TOKEN_ENCRYPTION_KEYS',
            'OIDC_CLIENT_SECRET',
          ].includes(variable['name'] as string)
        ) {
          assert.equal(
            variable['value'],
            undefined,
            `${name}: ${String(variable['name'])} only from a Secret`,
          );
          assert.ok(get(variable, 'valueFrom', 'secretKeyRef', 'name'), `${name}: secretKeyRef`);
        }
      }
    }
  }
  pass(`${label}: hardened pods (non-root, read-only, no capabilities, limits, probes, no token)`);

  assert.ok(!manifests.some((m) => m.kind === 'Secret'), 'the chart never creates a Secret');
  pass(`${label}: no Secret is created`);

  const config = manifests.find((m) => m.kind === 'ConfigMap');
  assert.equal(get(config, 'data', 'NODE_ENV'), 'production');
  assert.equal(get(config, 'data', 'AUTH_MODE'), 'session');
  assert.equal(get(config, 'data', 'SESSION_COOKIE_SECURE'), 'true');
  assert.equal(get(config, 'data', 'CLUSTER_URL_ALLOW_LOOPBACK'), 'false');
  assert.match(String(get(config, 'data', 'EMAIL_REPORT_MAX_ROWS')), /^\d+$/);
  const configText = JSON.stringify(config);
  for (const secret of ['DATABASE_URL', 'TOKEN_ENCRYPTION_KEYS', 'OIDC_CLIENT_SECRET']) {
    assert.ok(!configText.includes(`"${secret}"`), `${secret} is not in the ConfigMap`);
  }
  pass(`${label}: production configuration without secrets`);

  const job = manifests.find((m) => m.kind === 'Job');
  if (bundledDatabase) {
    // helm template has no cluster: the StatefulSet is not found, as on a first install.
    assert.equal(job?.metadata.annotations?.['helm.sh/hook'], 'post-install,post-upgrade');
    pass(`${label}: migrations run after the bundled PostgreSQL is installed`);
  } else {
    assert.equal(job?.metadata.annotations?.['helm.sh/hook'], 'pre-install,pre-upgrade');
    pass(`${label}: migrations run in a pre-install/pre-upgrade Job`);
  }
}

function policies(manifests: Manifest[]): Map<string, Json> {
  return new Map(
    manifests
      .filter((m) => m.kind === 'NetworkPolicy')
      .map((m) => [m.metadata.name, m.spec as Json]),
  );
}

function checkNetworkPolicies(manifests: Manifest[]): void {
  const byName = policies(manifests);
  const deny = byName.get('vf-vulnfleet-default-deny');
  assert.ok(deny, 'default deny policy');
  assert.deepEqual(deny['policyTypes'], ['Ingress', 'Egress']);
  assert.equal(deny['ingress'], undefined);
  assert.equal(deny['egress'], undefined);
  pass('network: default deny for ingress and egress');

  const cidrs = (spec: Json | undefined): string[] =>
    ((spec?.['egress'] as Json[] | undefined) ?? []).flatMap((rule) =>
      ((rule['to'] as Json[] | undefined) ?? []).map((peer) =>
        typeof get(peer, 'ipBlock', 'cidr') === 'string'
          ? (get(peer, 'ipBlock', 'cidr') as string)
          : 'selector',
      ),
    );
  assert.deepEqual(cidrs(byName.get('vf-vulnfleet-api')), [
    '10.20.0.5/32',
    '203.0.113.10/32',
    '203.0.113.25/32',
  ]);
  assert.ok(
    !cidrs(byName.get('vf-vulnfleet-api')).some(
      (cidr) => cidr.startsWith('10.30.') || cidr.startsWith('198.51.100.'),
    ),
  );
  pass(
    'network: the api reaches the database, the OIDC issuer, and the SMTP server, never a cluster',
  );

  assert.deepEqual(cidrs(byName.get('vf-vulnfleet-collector')), [
    '10.20.0.5/32',
    '10.30.0.0/16',
    '198.51.100.0/24',
  ]);
  pass('network: the collector reaches the database and the cluster APIs');

  const web = byName.get('vf-vulnfleet-web');
  assert.deepEqual(cidrs(web), ['selector']);
  const webTarget = ((web?.['egress'] as Json[])[0]?.['to'] as Json[])[0];
  assert.equal(get(webTarget, 'podSelector', 'matchLabels', 'app.kubernetes.io/component'), 'api');
  pass('network: the web reaches only the api');

  assert.deepEqual(cidrs(byName.get('vf-vulnfleet-migrate')), ['10.20.0.5/32']);
  assert.equal(byName.get('vf-vulnfleet-migrate')?.['ingress'], undefined);
  pass('network: the migrate job reaches only the database');

  for (const name of ['vf-vulnfleet-api', 'vf-vulnfleet-collector']) {
    const ingress = (byName.get(name)?.['ingress'] as Json[])[0];
    const ports = (ingress?.['ports'] as Json[]).map((port) => port['port']);
    assert.deepEqual(ports, [name.endsWith('api') ? 3000 : 3001]);
  }
  pass('network: metrics scrape only on the component port');
}

function checkMinimal(manifests: Manifest[]): void {
  assert.ok(
    !manifests.some((m) =>
      [
        'Ingress',
        'HTTPRoute',
        'NetworkPolicy',
        'ServiceMonitor',
        'PrometheusRule',
        'HorizontalPodAutoscaler',
      ].includes(m.kind),
    ),
  );
  pass('minimal: optional resources off (Ingress, HTTPRoute, NetworkPolicy, monitoring, HPA)');

  // Images default to the published ones, tagged with the chart appVersion.
  const images = manifests
    .filter((m) => m.kind === 'Deployment' || m.kind === 'Job')
    .flatMap((m) => (podSpecOf(m)['containers'] as Json[]).map((c) => String(c['image'])))
    .sort();
  assert.deepEqual(images, [
    `ghcr.io/devaiops-labs/vulnfleet-api-migrate:${appVersion}`,
    `ghcr.io/devaiops-labs/vulnfleet-api:${appVersion}`,
    `ghcr.io/devaiops-labs/vulnfleet-api:${appVersion}`,
    `ghcr.io/devaiops-labs/vulnfleet-web:${appVersion}`,
  ]);
  pass(`minimal: published images tagged with the chart appVersion (${appVersion})`);

  const web = manifests.find(
    (m) => m.kind === 'Deployment' && m.metadata.name === 'vf-vulnfleet-web',
  );
  const proxies = ((podSpecOf(web as Manifest)['containers'] as Json[])[0]?.['env'] as Json[]).find(
    (variable) => variable['name'] === 'VULNFLEET_TRUSTED_PROXIES',
  );
  assert.match(String(proxies?.['value']), /^10\.0\.0\.0\/8,172\.16\.0\.0\/12,192\.168\.0\.0\/16/);
  pass('minimal: the private ranges are trusted proxies by default');

  // No identity provider listed: the api has egress to the database only.
  const byName = policies(render('minimal-values.yaml', minimalPolicies));
  const apiEgress = byName.get('vf-vulnfleet-api')?.['egress'] as Json[];
  assert.equal(apiEgress.length, 1);
  pass('minimal with network policies: api egress limited to the database');

  // Single sign-on is configured in the portal (0.3): listing the identity provider is
  // enough, without the deprecated oidc.* values.
  const withIdp = policies(
    render('minimal-values.yaml', [
      ...minimalPolicies,
      '--set',
      'networkPolicy.oidc.to[0].ipBlock.cidr=203.0.113.10/32',
    ]),
  );
  assert.equal((withIdp.get('vf-vulnfleet-api')?.['egress'] as Json[]).length, 2);
  pass('minimal with network policies: networkPolicy.oidc opens the api to the identity provider');

  // Email is configured in the portal (0.5): listing the SMTP server opens the api to it,
  // and the collector stays closed to it.
  const withSmtp = policies(
    render('minimal-values.yaml', [
      ...minimalPolicies,
      '--set',
      'networkPolicy.smtp.to[0].ipBlock.cidr=203.0.113.25/32',
    ]),
  );
  const smtpEgress = withSmtp.get('vf-vulnfleet-api')?.['egress'] as Json[];
  assert.equal(smtpEgress.length, 2);
  assert.deepEqual(
    (smtpEgress[1]?.['ports'] as Json[]).map((port) => port['port']),
    [587, 465],
  );
  assert.ok(
    !JSON.stringify(withSmtp.get('vf-vulnfleet-collector')).includes('203.0.113.25'),
    'the collector does not reach the SMTP server',
  );
  pass('minimal with network policies: networkPolicy.smtp opens the api to the SMTP server');

  const withoutDestinations = render('minimal-values.yaml', [
    ...minimalPolicies,
    '--set',
    'networkPolicy.database.to=null',
    '--set',
    'networkPolicy.clusterApis.to=null',
  ]);
  const closed = policies(withoutDestinations);
  for (const name of ['vf-vulnfleet-api', 'vf-vulnfleet-collector', 'vf-vulnfleet-migrate']) {
    assert.equal(
      closed.get(name)?.['egress'],
      undefined,
      `${name}: nothing allowed without destinations`,
    );
  }
  pass('minimal with network policies: without destinations nothing is allowed (deny by default)');
}

function checkFull(manifests: Manifest[]): void {
  const images = manifests
    .filter((m) => m.kind === 'Deployment' || m.kind === 'Job')
    .flatMap((m) => (podSpecOf(m)['containers'] as Json[]).map((c) => String(c['image'])));
  assert.ok(
    images.includes(
      'registry.example.com/platform/vulnfleet-api:0.10.0@sha256:0000000000000000000000000000000000000000000000000000000000000001',
    ),
  );
  pass('full: images pinned by tag and digest');
  const ingress = manifests.find((m) => m.kind === 'Ingress');
  assert.equal(get(ingress, 'spec', 'tls', '0', 'secretName'), 'vulnfleet-tls');
  assert.equal(
    get(ingress, 'spec', 'rules', '0', 'http', 'paths', '0', 'backend', 'service', 'name'),
    'vf-vulnfleet-web',
  );
  pass('full: Ingress with TLS, routed to the web only');
  const route = manifests.find((m) => m.kind === 'HTTPRoute');
  assert.equal(get(route, 'apiVersion'), 'gateway.networking.k8s.io/v1');
  assert.equal(get(route, 'spec', 'parentRefs', '0', 'name'), 'public');
  assert.equal(get(route, 'spec', 'parentRefs', '0', 'namespace'), 'gateway-system');
  assert.deepEqual(get(route, 'spec', 'hostnames'), ['vulnfleet.example.com']);
  assert.equal(get(route, 'spec', 'rules', '0', 'backendRefs', '0', 'name'), 'vf-vulnfleet-web');
  assert.equal(get(route, 'spec', 'rules', '0', 'backendRefs', '0', 'port'), 80);
  assert.equal(get(route, 'metadata', 'labels', 'gateway'), 'public');
  pass('full: Gateway API HTTPRoute to the web, host from config.publicUrl');
  const monitor = manifests.find((m) => m.kind === 'ServiceMonitor');
  assert.equal(get(monitor, 'spec', 'endpoints', '0', 'path'), '/metrics');
  assert.ok(manifests.some((m) => m.kind === 'PrometheusRule'));
  pass('full: ServiceMonitor and PrometheusRule');
}

function checkPostgresql(manifests: Manifest[]): void {
  const statefulSet = manifests.find((m) => m.kind === 'StatefulSet');
  assert.equal(statefulSet?.metadata.name, 'vf-vulnfleet-postgresql');
  const pod = podSpecOf(statefulSet);
  const container = (pod['containers'] as Json[])[0] as Json;
  assert.equal(container['image'], 'postgres:16');
  assert.equal(get(pod, 'securityContext', 'runAsUser'), 999);
  assert.equal(get(pod, 'securityContext', 'fsGroup'), 999);
  pass('postgresql: postgres:16 by default, as the non-root postgres user (999)');

  const env = new Map(
    (container['env'] as Json[]).map((variable) => [variable['name'] as string, variable]),
  );
  assert.equal(get(env.get('POSTGRES_PASSWORD'), 'valueFrom', 'secretKeyRef', 'name'), 'vulnfleet');
  assert.equal(
    get(env.get('POSTGRES_PASSWORD'), 'valueFrom', 'secretKeyRef', 'key'),
    'POSTGRES_PASSWORD',
  );
  assert.equal(get(env.get('POSTGRES_USER'), 'value'), 'vulnfleet');
  assert.equal(get(env.get('POSTGRES_DB'), 'value'), 'vulnfleet');
  pass('postgresql: the password comes from the existing Secret');

  for (const probe of ['startupProbe', 'livenessProbe', 'readinessProbe']) {
    assert.equal(get(container, probe, 'exec', 'command', '0'), 'pg_isready', probe);
  }
  const claim = get(statefulSet, 'spec', 'volumeClaimTemplates', '0') as Json;
  assert.equal(get(claim, 'spec', 'resources', 'requests', 'storage'), '8Gi');
  assert.equal(
    get(statefulSet, 'spec', 'persistentVolumeClaimRetentionPolicy', 'whenDeleted'),
    'Retain',
  );
  pass('postgresql: pg_isready probes and an 8Gi volume kept on uninstall');

  const service = manifests.find(
    (m) => m.kind === 'Service' && m.metadata.name === 'vf-vulnfleet-postgresql',
  );
  assert.equal(get(service, 'spec', 'ports', '0', 'port'), 5432);
  assert.equal(get(service, 'spec', 'type'), 'ClusterIP');
  pass('postgresql: ClusterIP Service on 5432');

  // The migrate Job waits until the StatefulSet is Ready through the Kubernetes API (0.6.1),
  // not with pg_isready against the Service (0.6.0 looped forever: as UID 10001, without a
  // user name, pg_isready answers "no attempt").
  const job = manifests.find((m) => m.kind === 'Job') as Manifest;
  const jobPod = podSpecOf(job);
  const wait = (jobPod['initContainers'] as Json[])[0] as Json;
  assert.equal(wait['name'], 'wait-for-postgresql');
  assert.match(String(wait['image']), /^registry\.k8s\.io\/kubectl:v\d+\.\d+\.\d+$/);
  assert.deepEqual((wait['command'] as string[]).slice(0, 4), [
    'kubectl',
    'rollout',
    'status',
    'statefulset/vf-vulnfleet-postgresql',
  ]);
  assert.ok(!JSON.stringify(wait).includes('pg_isready'), 'no pg_isready in the wait');
  assert.equal(jobPod['serviceAccountName'], 'vf-vulnfleet-migrate');
  assert.equal(jobPod['automountServiceAccountToken'], false);
  const mounts = (container: Json): string[] =>
    ((container['volumeMounts'] as Json[] | undefined) ?? []).map((m) => String(m['name']));
  assert.ok(mounts(wait).includes('kube-api-access'));
  assert.ok(
    !mounts((jobPod['containers'] as Json[])[0] as Json).includes('kube-api-access'),
    'the migrate container gets no token',
  );
  pass(
    'postgresql: the migrate Job waits for the StatefulSet to be Ready (token in the wait only)',
  );

  const role = manifests.find((m) => m.kind === 'Role');
  assert.deepEqual(get(role, 'rules'), [
    {
      apiGroups: ['apps'],
      resources: ['statefulsets'],
      resourceNames: ['vf-vulnfleet-postgresql'],
      verbs: ['get', 'list', 'watch'],
    },
  ]);
  const binding = manifests.find((m) => m.kind === 'RoleBinding');
  assert.equal(get(binding, 'subjects', '0', 'name'), 'vf-vulnfleet-migrate');
  assert.equal(get(binding, 'roleRef', 'name'), 'vf-vulnfleet-migrate');
  assert.equal(
    get(
      manifests.find(
        (m) => m.kind === 'ServiceAccount' && m.metadata.name === 'vf-vulnfleet-migrate',
      ),
      'automountServiceAccountToken',
    ),
    false,
  );
  pass('postgresql: the migrate ServiceAccount can only read the PostgreSQL StatefulSet');

  const byName = policies(manifests);
  const component = (spec: Json | undefined, index: number): unknown =>
    get(
      ((spec?.['egress'] as Json[] | undefined) ?? [])[index],
      'to',
      '0',
      'podSelector',
      'matchLabels',
      'app.kubernetes.io/component',
    );
  for (const name of ['vf-vulnfleet-api', 'vf-vulnfleet-collector', 'vf-vulnfleet-migrate']) {
    assert.equal(component(byName.get(name), 0), 'postgresql', `${name}: egress to PostgreSQL`);
  }
  const migrateEgress = byName.get('vf-vulnfleet-migrate')?.['egress'] as Json[];
  assert.equal(get(migrateEgress[1], 'to', '0', 'ipBlock', 'cidr'), '10.0.0.1/32');
  assert.deepEqual(
    (migrateEgress[1]?.['ports'] as Json[]).map((port) => port['port']),
    [443, 6443],
  );
  assert.ok(
    !JSON.stringify(byName.get('vf-vulnfleet-api')).includes('10.0.0.1/32'),
    'only migrate reaches the Kubernetes API',
  );
  const database = byName.get('vf-vulnfleet-postgresql');
  assert.deepEqual(
    (get(database, 'ingress', '0', 'from') as Json[]).map((peer) =>
      get(peer, 'podSelector', 'matchLabels', 'app.kubernetes.io/component'),
    ),
    ['api', 'collector', 'migrate'],
  );
  assert.equal(database?.['egress'], undefined);
  pass(
    'postgresql: reached only by api, collector, and migrate; no egress; migrate reaches the Kubernetes API',
  );

  const withoutPersistence = render('postgresql-values.yaml', [
    '--set',
    'postgresql.persistence.enabled=false',
  ]);
  const ephemeral = withoutPersistence.find((m) => m.kind === 'StatefulSet') as Manifest;
  assert.equal(get(ephemeral, 'spec', 'volumeClaimTemplates'), undefined);
  assert.ok(
    (podSpecOf(ephemeral)['volumes'] as Json[]).some(
      (volume) => volume['name'] === 'data' && volume['emptyDir'],
    ),
  );
  const withClaim = render('postgresql-values.yaml', [
    '--set',
    'postgresql.persistence.existingClaim=vulnfleet-db',
    '--set',
    'postgresql.auth.existingSecret=vulnfleet-db',
    '--set',
    'postgresql.image.tag=17',
  ]);
  const claimed = withClaim.find((m) => m.kind === 'StatefulSet') as Manifest;
  assert.ok(
    (podSpecOf(claimed)['volumes'] as Json[]).some(
      (volume) => get(volume, 'persistentVolumeClaim', 'claimName') === 'vulnfleet-db',
    ),
  );
  assert.equal(((podSpecOf(claimed)['containers'] as Json[])[0] as Json)['image'], 'postgres:17');
  const api = withClaim.find(
    (m) => m.kind === 'Deployment' && m.metadata.name === 'vf-vulnfleet-api',
  ) as Manifest;
  const password = ((podSpecOf(api)['containers'] as Json[])[0]?.['env'] as Json[]).find(
    (variable) => variable['name'] === 'DATABASE_PASSWORD',
  );
  assert.equal(get(password, 'valueFrom', 'secretKeyRef', 'name'), 'vulnfleet-db');
  pass('postgresql: emptyDir without persistence, existing claim, Secret, and image tag');

  // Without the bundled PostgreSQL nothing of it is rendered and DATABASE_URL is read from
  // the Secret (checked by checkWorkloads for the minimal and full values).
  const external = render('minimal-values.yaml');
  assert.ok(!external.some((m) => m.metadata.name === 'vf-vulnfleet-postgresql'));
  assert.ok(!external.some((m) => ['Role', 'RoleBinding'].includes(m.kind)));
  const externalJob = podSpecOf(external.find((m) => m.kind === 'Job') as Manifest);
  assert.equal(externalJob['initContainers'], undefined);
  assert.equal(externalJob['serviceAccountName'], undefined);
  pass('postgresql: off by default (no StatefulSet, RBAC, or wait)');
}

/** SBOM reports (0.7.0, docs/adr/0021): the flag and the SBOM page size reach api and collector. */
function checkSbom(minimalManifests: Manifest[], fullManifests: Manifest[]): void {
  const configOf = (manifests: Manifest[]) =>
    get(
      manifests.find(
        (m) => m.kind === 'ConfigMap' && get(m, 'data', 'SYNC_PAGE_SIZE') !== undefined,
      ),
      'data',
    ) as Record<string, string>;
  assert.equal(configOf(minimalManifests)['SBOM_ENABLED'], 'true');
  assert.equal(configOf(minimalManifests)['SYNC_SBOM_PAGE_SIZE'], '10');
  pass('sbom: on by default, with a page of 10 SBOM reports');
  assert.equal(configOf(fullManifests)['SYNC_SBOM_PAGE_SIZE'], '5');
  const off = configOf(render('minimal-values.yaml', ['--set', 'config.sbom.enabled=false']));
  assert.equal(off['SBOM_ENABLED'], 'false');
  pass('sbom: config.sbom.enabled and config.sync.sbomPageSize reach the ConfigMap');
  assert.equal(configOf(minimalManifests)['SECRETS_ENABLED'], 'true');
  const secretsOff = configOf(
    render('minimal-values.yaml', ['--set', 'config.secrets.enabled=false']),
  );
  assert.equal(secretsOff['SECRETS_ENABLED'], 'false');
  pass('secrets: on by default; config.secrets.enabled reaches the ConfigMap');
  assert.equal(configOf(minimalManifests)['CONFIG_AUDIT_ENABLED'], 'true');
  const configAuditOff = configOf(
    render('minimal-values.yaml', ['--set', 'config.configAudit.enabled=false']),
  );
  assert.equal(configAuditOff['CONFIG_AUDIT_ENABLED'], 'false');
  pass('config audit: on by default; config.configAudit.enabled reaches the ConfigMap');
  // The reader RBAC of the monitored clusters lives in deploy/cluster-rbac, not in the chart.
  assert.ok(
    ![...minimalManifests, ...fullManifests].some((m) =>
      ['ClusterRole', 'ClusterRoleBinding'].includes(m.kind),
    ),
  );
  pass('sbom: the chart creates no cluster-wide RBAC');
}

console.log(`Helm chart tests (${localHelm ? 'local helm' : HELM_IMAGE.split('@')[0]})`);
for (const values of ['minimal-values.yaml', 'full-values.yaml', 'postgresql-values.yaml']) {
  const lint = helm(['lint', '--strict', '@chart', '-f', `@chart/ci/${values}`]);
  assert.equal(lint.status, 0, `helm lint failed:\n${lint.stdout}${lint.stderr}`);
  pass(`helm lint --strict (${values})`);
}
const minimal = render('minimal-values.yaml');
const full = render('full-values.yaml');
checkWorkloads(minimal, 'minimal');
checkWorkloads(full, 'full');
checkNetworkPolicies(full);
checkMinimal(minimal);
checkFull(full);
checkSbom(minimal, full);
const bundled = render('postgresql-values.yaml');
checkWorkloads(bundled, 'postgresql', true);
checkPostgresql(bundled);

refuses(
  'a missing Secret reference',
  ['--set', 'secrets.existingSecret='],
  /secrets\.existingSecret is required/,
);
refuses(
  'a plain-http public URL',
  ['--set', 'config.publicUrl=http://vulnfleet.example.com'],
  /publicUrl/,
);
refuses(
  'a writable root filesystem',
  ['--set', 'containerSecurityContext.readOnlyRootFilesystem=false'],
  /readOnlyRootFilesystem/,
);
refuses(
  'overriding AUTH_MODE through extraEnv',
  ['--set', 'config.extraEnv[0].name=AUTH_MODE', '--set', 'config.extraEnv[0].value=dev'],
  /extraEnv/,
);
refuses(
  'an HTTPRoute without a Gateway',
  ['--set', 'httpRoute.enabled=true'],
  /httpRoute\.parentRefs is required/,
);
refuses('an invalid image digest', ['--set', 'api.image.digest=latest'], /digest/);
refuses(
  'a PostgreSQL user name that is not safe in DATABASE_URL',
  ['--set', 'postgresql.enabled=true', '--set', 'postgresql.auth.username=vf@admin'],
  /username/,
);
refuses(
  'a PostgreSQL running as root',
  ['--set', 'postgresql.enabled=true', '--set', 'postgresql.uid=0'],
  /uid/,
);
refuses('an SBOM page size of 0', ['--set', 'config.sync.sbomPageSize=0'], /sbomPageSize/);
refuses('an SBOM page size over 100', ['--set', 'config.sync.sbomPageSize=101'], /sbomPageSize/);
refuses('OIDC without an issuer', ['--set', 'oidc.enabled=true'], /oidc\.issuerUrl is required/);
refuses(
  'a plain-http OIDC issuer',
  ['--set', 'oidc.enabled=true', '--set', 'oidc.issuerUrl=http://sso.example.com'],
  /issuerUrl/,
);

const kubeconform = !spawnSync('kubeconform', ['-v'], { stdio: 'ignore' }).error;
if (kubeconform) {
  const directory = mkdtempSync(join(tmpdir(), 'vulnfleet-helm-'));
  try {
    const files = ['minimal-values.yaml', 'full-values.yaml', 'postgresql-values.yaml'].map(
      (values) => {
        const file = join(directory, values);
        writeFileSync(file, helm(['template', 'vf', '@chart', '-f', `@chart/ci/${values}`]).stdout);
        return file;
      },
    );
    const result = spawnSync(
      'kubeconform',
      [
        '-strict',
        '-summary',
        '-schema-location',
        'default',
        '-schema-location',
        'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json',
        ...files,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, 0, result.stdout + result.stderr);
    pass(`kubeconform: ${result.stdout.trim().split('\n').at(-1) ?? ''}`);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
} else {
  console.log('  --  kubeconform not on PATH: Kubernetes schema validation skipped');
}
console.log(`${passed} checks passed`);
