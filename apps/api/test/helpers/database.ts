import { randomBytes } from 'node:crypto';
import pg from 'pg';
import { inject } from 'vitest';

const TEMPLATE_DATABASE = 'vulnfleet_template';

/** Creates an isolated, migrated database for one test file. */
export async function createTestDatabase(): Promise<{ url: string; drop: () => Promise<void> }> {
  const adminUrl = inject('postgresAdminUrl');
  const name = `test_${randomBytes(6).toString('hex')}`;
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  try {
    await admin.query(`CREATE DATABASE ${name} TEMPLATE ${TEMPLATE_DATABASE}`);
  } finally {
    await admin.end();
  }
  const url = new URL(adminUrl);
  url.pathname = `/${name}`;
  return {
    url: url.toString(),
    drop: async () => {
      const client = new pg.Client({ connectionString: adminUrl });
      await client.connect();
      try {
        await client.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
      } finally {
        await client.end();
      }
    },
  };
}

/** Plain pg client for assertions straight against the tables. */
export async function sqlClient(url: string): Promise<pg.Client> {
  const client = new pg.Client({ connectionString: url });
  await client.connect();
  return client;
}

/**
 * Counts every severity (the default counts CRITICAL and HIGH only). For scenarios
 * written before the vulnerability settings existed, whose fixtures expect every finding.
 */
export async function countEverySeverity(url: string): Promise<void> {
  const client = await sqlClient(url);
  try {
    await client.query(
      `UPDATE settings SET severities = '{CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN}', "updatedAt" = now()`,
    );
  } finally {
    await client.end();
  }
}
