import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import {
  clusterSetupScript,
  isValidNamespace,
  READER_MANIFEST,
  shellQuote,
} from '@/features/admin/cluster-setup-script';
import { mockApi } from './mock-api';
import { renderRoute } from './render';

const page = <T,>(items: T[]) => ({ items, page: 1, pageSize: 25, total: items.length });

describe('cluster setup script', () => {
  it('applies exactly the objects of deploy/cluster-rbac, in the chosen namespace', () => {
    const file = readFileSync(
      resolve(__dirname, '../../../deploy/cluster-rbac/vulnfleet-reader.yaml'),
      'utf8',
    );
    const documents = file
      .split('\n')
      .filter((line) => !line.startsWith('#'))
      .join('\n')
      .split(/^---$/m)
      .map((doc) => doc.trim());
    // The namespace belongs to the Trivy Operator: deleting the file must not delete it.
    expect(file).not.toContain('kind: Namespace');
    const expected = documents.join('\n---\n').replaceAll('trivy-system', '${NAMESPACE}');
    expect(READER_MANIFEST).toBe(expected);
  });

  it('puts the context and namespace at the top', () => {
    const script = clusterSetupScript('arn:aws:eks:us-east-1:1:cluster/prod', 'security');
    const lines = script.split('\n');
    expect(lines).toContain('CONTEXT="arn:aws:eks:us-east-1:1:cluster/prod"');
    expect(lines).toContain('NAMESPACE="security"');
    expect(script).toContain('kubectl config use-context "$CONTEXT"');
    expect(script).toContain('kubectl create namespace "$NAMESPACE"');
    expect(script).toContain("jsonpath='{.data.ca\\.crt}'");
    expect(script.trimEnd().endsWith(')')).toBe(true);
  });

  it('quotes unusual context names so they stay data', () => {
    expect(shellQuote('')).toBe('""');
    expect(shellQuote('gke_proj_europe-west1_prod')).toBe('"gke_proj_europe-west1_prod"');
    expect(shellQuote('a"b$(id)')).toBe(`'a"b$(id)'`);
    expect(shellQuote("it's")).toBe(`'it'\\''s'`);
  });

  it('validates namespaces as DNS labels', () => {
    expect(isValidNamespace('trivy-system')).toBe(true);
    expect(isValidNamespace('Vulnfleet')).toBe(false);
    expect(isValidNamespace('-x')).toBe(false);
    expect(isValidNamespace('a'.repeat(64))).toBe(false);
  });
});

describe('register cluster setup commands', () => {
  it('says that the Trivy Operator must be there first and links to its installation', async () => {
    mockApi({ '/api/v1/admin/clusters': page([]) });
    renderRoute('/system/clusters');
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Register cluster' }));
    const note = screen.getByRole('note', { name: 'Before you start' });
    expect(note).toHaveTextContent('The Trivy Operator must already be running in the cluster.');
    expect(within(note).getByRole('link')).toHaveAttribute('href', '/trivy-operator/install');
    await user.click(screen.getByRole('button', { name: 'Show setup commands' }));
    const panel = screen.getByRole('region', { name: 'Setup commands' });
    expect(within(panel).getByLabelText('Namespace')).toHaveValue('trivy-system');
    expect(within(panel).getByLabelText('Setup script')).toHaveTextContent(
      'NAMESPACE="trivy-system"',
    );
  });

  it('fills the script from the fields and copies it', async () => {
    mockApi({ '/api/v1/admin/clusters': page([]) });
    renderRoute('/system/clusters');
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Register cluster' }));
    await user.click(screen.getByRole('button', { name: 'Show setup commands' }));
    const panel = screen.getByRole('region', { name: 'Setup commands' });
    await user.type(within(panel).getByLabelText('Kube context'), 'prod-eu');
    const ns = within(panel).getByLabelText('Namespace');
    await user.clear(ns);
    await user.type(ns, 'security');
    const code = within(panel).getByLabelText('Setup script');
    expect(code).toHaveTextContent('CONTEXT="prod-eu"');
    expect(code).toHaveTextContent('NAMESPACE="security"');
    await user.click(within(panel).getByRole('button', { name: 'Copy' }));
    expect(await navigator.clipboard.readText()).toContain('CONTEXT="prod-eu"');
    expect(within(panel).getByRole('status')).toHaveTextContent('Script copied');
    await user.click(screen.getByRole('button', { name: 'Hide setup commands' }));
    expect(screen.queryByRole('region', { name: 'Setup commands' })).not.toBeInTheDocument();
  });

  it('shows the script block in the opposite theme of the page', async () => {
    mockApi({ '/api/v1/admin/clusters': page([]) });
    renderRoute('/system/clusters');
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Register cluster' }));
    await user.click(screen.getByRole('button', { name: 'Show setup commands' }));
    const block = screen.getByTestId('setup-script-block');
    // Dark on a light page; light on a dark page (the dark: variant).
    expect(block).toHaveClass(
      'bg-zinc-950',
      'text-zinc-100',
      'dark:bg-zinc-50',
      'dark:text-zinc-900',
    );
  });

  it('flags an invalid namespace and disables copying', async () => {
    mockApi({ '/api/v1/admin/clusters': page([]) });
    renderRoute('/system/clusters');
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Register cluster' }));
    await user.click(screen.getByRole('button', { name: 'Show setup commands' }));
    const panel = screen.getByRole('region', { name: 'Setup commands' });
    const ns = within(panel).getByLabelText('Namespace');
    await user.clear(ns);
    await user.type(ns, 'Bad_NS');
    expect(ns).toHaveAttribute('aria-invalid', 'true');
    expect(within(panel).getByRole('button', { name: 'Copy' })).toBeDisabled();
  });
});
