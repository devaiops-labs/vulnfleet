import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { clusterSetupScript } from '@/features/admin/cluster-setup-script';

// A fake kubectl: the script runs end to end without a cluster.
const FAKE_KUBECTL = `#!/bin/sh
case "$*" in
  *"get crd"*) [ -z "$NO_OPERATOR" ] || { echo 'NotFound' >&2; exit 1; } ;;
  *"get clusterrolebinding"*) printf '%s' "$PREVIOUS_NAMESPACE" ;;
  *"get namespace"*) exit 1 ;;
  *"apply -f -"*) cat > "$FAKE_DIR/applied.yaml"; echo applied ;;
  *"jsonpath={.data.token}"*) printf 'dG9rZW4tYWJj' ;;
  *"jsonpath={.data.ca\\.crt}"*) printf 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUIKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=' ;;
  *"auth can-i list secrets"*|*"auth can-i list pods"*) echo no; exit 1 ;;
  *"auth can-i"*) echo yes ;;
  *"config view"*) printf 'https://10.0.0.1:6443' ;;
  *) echo "kubectl $*" >> "$FAKE_DIR/calls.log" ;;
esac
`;

const shells = ['sh', 'dash', 'bash', 'zsh'].filter(
  (shell) => spawnSync('which', [shell]).status === 0,
);
const dir = mkdtempSync(join(tmpdir(), 'vf-setup-'));
writeFileSync(join(dir, 'kubectl'), FAKE_KUBECTL);
chmodSync(join(dir, 'kubectl'), 0o755);
const env = { ...process.env, PATH: `${dir}:${process.env.PATH ?? ''}`, FAKE_DIR: dir };

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe.skipIf(process.platform === 'win32' || shells.length === 0)(
  'setup script in a shell',
  () => {
    it('starts with a POSIX shebang and uses no bash-only options', () => {
      const script = clusterSetupScript('prod', 'security');
      expect(script.startsWith('#!/bin/sh\n')).toBe(true);
      expect(script).not.toMatch(/pipefail|\[\[|\$\(seq /);
      // BusyBox (Alpine) base64 only takes -d, not --decode.
      expect(script).not.toMatch(/base64 --decode/);
    });

    it.each(shells)('runs with %s and prints the three values', (shell) => {
      const file = join(dir, `setup-${shell}.sh`);
      writeFileSync(file, clusterSetupScript('prod-eu', 'security'));
      const output = execFileSync(shell, [file], { env, encoding: 'utf8' });
      expect(output).toContain('https://10.0.0.1:6443');
      expect(output).toContain('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----');
      expect(output).toContain('token-abc');
      expect(output).toMatch(/list secrets:\s+no/);
      expect(readFileSync(join(dir, 'applied.yaml'), 'utf8')).toContain('namespace: security');
      const calls = readFileSync(join(dir, 'calls.log'), 'utf8');
      expect(calls).toContain('kubectl config use-context prod-eu');
      expect(calls).toContain('kubectl create namespace security');
      expect(output).not.toContain('NOTE:');
      rmSync(join(dir, 'calls.log'));
    });

    it.each(shells)('changes nothing without the Trivy Operator (%s)', (shell) => {
      const file = join(dir, `missing-${shell}.sh`);
      writeFileSync(file, clusterSetupScript('prod-eu', 'trivy-system'));
      rmSync(join(dir, 'applied.yaml'), { force: true });
      const result = spawnSync(shell, [file], {
        env: { ...env, NO_OPERATOR: '1' },
        encoding: 'utf8',
      });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Trivy Operator > Installation');
      expect(existsSync(join(dir, 'applied.yaml'))).toBe(false);
      expect(readFileSync(join(dir, 'calls.log'), 'utf8')).not.toContain('create namespace');
      rmSync(join(dir, 'calls.log'));
    });

    it.each(shells)('warns when access moves from another namespace (%s)', (shell) => {
      const file = join(dir, `moved-${shell}.sh`);
      writeFileSync(file, clusterSetupScript('prod-eu', 'trivy-system'));
      const run = (previous: string) =>
        execFileSync(shell, [file], {
          env: { ...env, PREVIOUS_NAMESPACE: previous },
          encoding: 'utf8',
        });
      expect(run('vulnfleet-system')).toContain(
        'access moved from namespace vulnfleet-system to trivy-system',
      );
      expect(run('trivy-system')).not.toContain('NOTE:');
      rmSync(join(dir, 'calls.log'));
    });

    it.each(shells)('stops with a clear message when CONTEXT is empty (%s)', (shell) => {
      const file = join(dir, `empty-${shell}.sh`);
      writeFileSync(file, clusterSetupScript('', 'trivy-system'));
      const result = spawnSync(shell, [file], { env, encoding: 'utf8' });
      expect(result.status).toBe(1);
      expect(result.stderr).toContain('Set CONTEXT first');
    });
  },
);
