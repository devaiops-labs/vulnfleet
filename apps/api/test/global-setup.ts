import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import type { TestProject } from 'vitest/node';

export const POSTGRES_IMAGE = 'postgres:18.7-alpine3.24';
export const TEMPLATE_DATABASE = 'vulnfleet_template';

declare module 'vitest' {
  export interface ProvidedContext {
    postgresAdminUrl: string;
  }
}

let container: StartedPostgreSqlContainer | undefined;

/**
 * Starts one PostgreSQL container for the whole api test run and applies the real
 * migrations to a template database. Each test file clones it (see helpers/database.ts).
 */
export async function setup(project: TestProject): Promise<void> {
  container = await new PostgreSqlContainer(POSTGRES_IMAGE).withDatabase(TEMPLATE_DATABASE).start();
  const templateUrl = container.getConnectionUri();
  const require = createRequire(import.meta.url);
  execFileSync(process.execPath, [require.resolve('prisma/build/index.js'), 'migrate', 'deploy'], {
    cwd: new URL('..', import.meta.url),
    env: { ...process.env, DATABASE_URL: templateUrl },
    stdio: 'pipe',
  });
  const admin = new URL(templateUrl);
  admin.pathname = '/postgres';
  project.provide('postgresAdminUrl', admin.toString());
}

export async function teardown(): Promise<void> {
  await container?.stop();
}
