import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';

/** The only cluster these tests may touch, created by scripts/kind-e2e.mjs. */
export const E2E_CLUSTER_NAME = 'vulnfleet-e2e';
export const E2E_CONTEXT = `kind-${E2E_CLUSTER_NAME}`;

export interface KubectlResult {
  code: number;
  stdout: string;
  stderr: string;
}

/**
 * Resolves the kubeconfig passed in E2E_KUBECONFIG and refuses anything that
 * could point at a real cluster: the default kubeconfig, a file with any other
 * context, or an API server that is not on loopback.
 */
export async function resolveE2eKubeconfig(): Promise<string> {
  const value = process.env.E2E_KUBECONFIG;
  if (!value) {
    throw new Error(
      'E2E_KUBECONFIG is not set. Run "pnpm test:kind", which creates a disposable kind cluster.',
    );
  }
  const path = resolve(value);
  if (!existsSync(path)) throw new Error(`E2E_KUBECONFIG does not exist: ${path}`);
  if (path === resolve(homedir(), '.kube', 'config')) {
    throw new Error('E2E_KUBECONFIG must be a dedicated file, never the default kubeconfig');
  }
  const kubectl = createKubectl(path);
  const contexts = (await kubectl.ok(['config', 'get-contexts', '-o', 'name']))
    .split(/\s+/)
    .filter(Boolean);
  if (contexts.length !== 1 || contexts[0] !== E2E_CONTEXT) {
    throw new Error(
      `E2E_KUBECONFIG must contain only the context ${E2E_CONTEXT}, found: ${contexts.join(', ')}`,
    );
  }
  const servers = (
    await kubectl.ok(['config', 'view', '-o', 'jsonpath={.clusters[*].cluster.server}'])
  )
    .split(/\s+/)
    .filter(Boolean);
  if (
    servers.length !== 1 ||
    !/^https:\/\/(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(servers[0] ?? '')
  ) {
    throw new Error('The e2e cluster API server must be a local kind cluster on loopback');
  }
  return path;
}

export function createKubectl(kubeconfig: string) {
  const run = (args: string[], input?: string): Promise<KubectlResult> =>
    new Promise((resolvePromise, reject) => {
      // Every command names the e2e context explicitly; "config" commands only read the file.
      const scope = args[0] === 'config' ? [] : ['--context', E2E_CONTEXT];
      const child = spawn('kubectl', ['--kubeconfig', kubeconfig, ...scope, ...args], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk));
      child.stderr.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk));
      child.on('error', reject);
      child.on('close', (code) => {
        resolvePromise({ code: code ?? 1, stdout, stderr });
      });
      child.stdin.end(input ?? '');
    });

  /** Runs kubectl and fails on a non-zero exit code. */
  const ok = async (args: string[], input?: string): Promise<string> => {
    const result = await run(args, input);
    if (result.code !== 0) {
      throw new Error(
        `kubectl ${args.join(' ')} failed (${String(result.code)}): ${result.stderr.trim()}`,
      );
    }
    return result.stdout;
  };

  return { run, ok };
}

export type Kubectl = ReturnType<typeof createKubectl>;

/** Polls until the check passes; RBAC changes reach the authorizer asynchronously. */
export async function eventually(check: () => Promise<boolean>, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await check()) return;
    if (Date.now() > deadline) throw new Error('Condition not met before the timeout');
    await new Promise((resolveTimer) => setTimeout(resolveTimer, 500));
  }
}
