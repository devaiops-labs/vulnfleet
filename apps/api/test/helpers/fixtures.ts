import { readFileSync } from 'node:fs';

const fixtureUrl = (path: string) => new URL(`../fixtures/${path}`, import.meta.url);

export type ReportFixture = Record<string, unknown> & {
  metadata: Record<string, unknown> & { name: string; namespace?: string };
};

export function loadReport(name: string): ReportFixture {
  return JSON.parse(readFileSync(fixtureUrl(`reports/${name}.json`), 'utf8')) as ReportFixture;
}

export function loadTls(name: string): string {
  return readFileSync(fixtureUrl(`tls/${name}`), 'utf8');
}

/** Namespaced fixtures of a typical cluster. */
export const NAMESPACED_FIXTURES = [
  'payments-api',
  'payments-worker',
  'shop-frontend',
  'shop-cache',
  'legacy-minimal',
];

export const FAKE_TOKEN = 'fake-sa-token-0123456789-abcdefghijklmnopqrstuvwxyz';
