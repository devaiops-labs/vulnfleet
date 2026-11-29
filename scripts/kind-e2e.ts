#!/usr/bin/env node
// Runs the collector end-to-end tests against a disposable kind cluster.
//
// The cluster gets its own kubeconfig file in a temporary directory, so the
// default kubeconfig and its current context are never read or changed.
// Requires docker, kind, and kubectl on PATH (inside WSL on Windows).
//
// Usage: pnpm test:kind [--keep]
//   --keep  leave the cluster running afterwards (delete it with
//           "kind delete cluster --name vulnfleet-e2e").
import { spawnSync, type SpawnSyncOptions } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const CLUSTER = 'vulnfleet-e2e';
const NODE_IMAGE = process.env.KIND_NODE_IMAGE ?? 'kindest/node:v1.37.0';
const keep = process.argv.includes('--keep');

function run(command: string, args: string[], options: SpawnSyncOptions = {}): number {
  console.log(`$ ${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, { stdio: 'inherit', ...options });
  if (result.error) throw result.error;
  return result.status ?? 1;
}

function capture(command: string, args: string[]): string {
  const result = spawnSync(command, args, { encoding: 'utf8' });
  if (result.error) throw result.error;
  return result.stdout;
}

for (const tool of ['docker', 'kind', 'kubectl']) {
  if (spawnSync(tool, ['version'], { stdio: 'ignore' }).error) {
    console.error(`${tool} was not found on PATH`);
    process.exit(1);
  }
}

if (capture('kind', ['get', 'clusters']).split(/\s+/).includes(CLUSTER)) {
  console.error(
    `A kind cluster named ${CLUSTER} already exists. Delete it first: kind delete cluster --name ${CLUSTER}`,
  );
  process.exit(1);
}

const workDir = mkdtempSync(join(tmpdir(), 'vulnfleet-kind-'));
const kubeconfig = join(workDir, 'kubeconfig');
let status: number;
try {
  status = run('kind', [
    'create',
    'cluster',
    '--name',
    CLUSTER,
    '--image',
    NODE_IMAGE,
    '--kubeconfig',
    kubeconfig,
    '--wait',
    '120s',
  ]);
  if (status === 0) {
    status = run(
      'pnpm',
      ['--filter', '@vulnfleet/api', 'exec', 'vitest', 'run', '--config', 'vitest.kind.config.ts'],
      {
        env: { ...process.env, E2E_KUBECONFIG: kubeconfig },
      },
    );
  }
} finally {
  if (keep) {
    console.log(`Cluster kept. Kubeconfig: ${kubeconfig}`);
  } else {
    run('kind', ['delete', 'cluster', '--name', CLUSTER, '--kubeconfig', kubeconfig]);
    rmSync(workDir, { recursive: true, force: true });
  }
}
process.exit(status);
