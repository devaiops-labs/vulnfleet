import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  adminEmailSettingsSchema,
  emailStatusSchema,
  emailTestResultSchema,
  findingListSchema,
  findingsReportResultSchema,
} from '@vulnfleet/shared';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FakeSmtpServer } from '../helpers/fake-smtp.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };

/** Outgoing email settings and findings reports sent by email (docs/adr/0019). */
describe('email', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  const smtp = new FakeSmtpServer();
  let alpha: string;

  const get = (path: string, headers: Record<string, string> = {}) =>
    request(testApp.server).get(path).set(headers);
  const put = (body: Record<string, unknown>, headers: Record<string, string> = {}) =>
    request(testApp.server)
      .put('/api/v1/admin/settings/email')
      .set({ ...CSRF, ...headers })
      .send(body);
  const sendReport = (body: Record<string, unknown>, headers: Record<string, string> = {}) =>
    request(testApp.server)
      .post('/api/v1/findings/email')
      .set({ ...CSRF, ...headers })
      .send(body);
  const settings = (overrides: Record<string, unknown> = {}) => ({
    enabled: true,
    host: '127.0.0.1',
    port: smtp.port,
    security: 'NONE',
    username: null,
    fromAddress: 'vulnfleet@example.com',
    fromName: 'Vulnfleet',
    allowedDomains: [],
    ...overrides,
  });

  beforeAll(async () => {
    database = await createTestDatabase();
    await kube.start();
    await smtp.start();
    collector = await createTestCollector(database.url);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.clustervulnerabilityreports = [loadReport('cluster-node')];
    expect(await collector.sync.sync(alpha, 'manual')).toMatchObject({ status: 'SUCCESS' });
    testApp = await createTestApp(database.url, {
      PUBLIC_URL: 'https://vulnfleet.example.com',
      EMAIL_REPORTS_PER_HOUR: '6',
    });
  });

  afterAll(async () => {
    await testApp.app.close();
    await collector.close();
    await smtp.stop();
    await kube.stop();
    await database.drop();
  });

  describe('settings', () => {
    it('start unconfigured: reports cannot be emailed', async () => {
      const admin = adminEmailSettingsSchema.parse(
        (await get('/api/v1/admin/settings/email').expect(200)).body,
      );
      expect(admin.settings).toBeNull();
      expect(admin.limits).toMatchObject({ perUserPerHour: 6 });
      expect(
        emailStatusSchema.parse((await get('/api/v1/settings/email').expect(200)).body),
      ).toEqual({ enabled: false, allowedDomains: [] });
      await sendReport({ clusterId: alpha, namespace: 'payments', to: 'a@example.com' }).expect(
        409,
      );
    });

    it('keep the password write-only and encrypted', async () => {
      const saved = adminEmailSettingsSchema.parse(
        (
          await put(
            settings({
              host: 'smtp.example.com',
              port: 587,
              security: 'STARTTLS',
              username: 'mailer',
              password: 'smtp-password-123',
              enabled: false,
            }),
          ).expect(200)
        ).body,
      );
      expect(saved.settings).toMatchObject({ username: 'mailer', passwordSet: true });
      const text = JSON.stringify((await get('/api/v1/admin/settings/email').expect(200)).body);
      expect(text).not.toContain('smtp-password-123');
      const client = await sqlClient(database.url);
      try {
        const row = await client.query<{ passwordCiphertext: Buffer }>(
          'SELECT "passwordCiphertext" FROM email_settings',
        );
        expect(row.rows[0]?.passwordCiphertext.toString('utf8')).not.toContain('smtp-password');
      } finally {
        await client.end();
      }
      // Saved again without a password: the stored one is kept for the same account.
      const kept = adminEmailSettingsSchema.parse(
        (
          await put(
            settings({
              host: 'smtp.example.com',
              port: 587,
              security: 'STARTTLS',
              username: 'mailer',
              enabled: false,
              fromName: 'Security',
            }),
          ).expect(200)
        ).body,
      );
      expect(kept.settings?.passwordSet).toBe(true);
      // ...but not sent to another server.
      await put(
        settings({
          host: 'smtp.other.example',
          port: 587,
          security: 'STARTTLS',
          username: 'mailer',
        }),
      ).expect(422);
      const audit = JSON.stringify(
        (await get('/api/v1/admin/audit-events?action=email_settings.updated').expect(200)).body,
      );
      expect(audit).toContain('smtp.example.com');
      expect(audit).not.toContain('smtp-password-123');
    });

    it('refuse credentials without TLS, metadata hosts, and invalid values', async () => {
      await put(settings({ username: 'mailer', password: 'x' })).expect(400);
      await put(settings({ host: '169.254.169.254' })).expect(422);
      await put(settings({ host: 'metadata.google.internal' })).expect(422);
      await put(settings({ host: 'smtp://example.com' })).expect(400);
      await put(settings({ port: 70000 })).expect(400);
      await put(settings({ fromAddress: 'not an address' })).expect(400);
      await put(settings({ allowedDomains: ['not a domain'] })).expect(400);
    });

    it('send a test message, and report the server error when it fails', async () => {
      const ok = emailTestResultSchema.parse(
        (
          await request(testApp.server)
            .post('/api/v1/admin/settings/email/test')
            .set(CSRF)
            .send({ settings: settings(), to: 'admin@example.com' })
            .expect(200)
        ).body,
      );
      expect(ok.ok).toBe(true);
      expect(smtp.messages.at(-1)?.to).toEqual(['admin@example.com']);
      expect(smtp.messages.at(-1)?.raw).toContain('test message');
      smtp.reject = 'Mailbox unavailable';
      const failed = emailTestResultSchema.parse(
        (
          await request(testApp.server)
            .post('/api/v1/admin/settings/email/test')
            .set(CSRF)
            .send({ settings: settings(), to: 'admin@example.com' })
            .expect(200)
        ).body,
      );
      smtp.reject = null;
      expect(failed.ok).toBe(false);
      expect(failed.message).toContain('Mailbox unavailable');
    });

    it('are for platform admins only; the status is readable by any signed-in user', async () => {
      const restricted = { 'X-Vulnfleet-Dev-Grants': 'none' };
      await get('/api/v1/admin/settings/email', restricted).expect(403);
      await put(settings(), restricted).expect(403);
      await request(testApp.server)
        .post('/api/v1/admin/settings/email/test')
        .set({ ...CSRF, ...restricted })
        .send({ settings: settings(), to: 'admin@example.com' })
        .expect(403);
      await get('/api/v1/settings/email', restricted).expect(200);
    });

    it('enable reports once saved enabled', async () => {
      await put(settings({ allowedDomains: ['Example.com'] })).expect(200);
      expect(
        emailStatusSchema.parse((await get('/api/v1/settings/email').expect(200)).body),
      ).toEqual({ enabled: true, allowedDomains: ['example.com'] });
    });
  });

  describe('findings reports', () => {
    it('email the findings of one namespace as a CSV attachment, and audit it', async () => {
      const expected = findingListSchema.parse(
        (
          await get(`/api/v1/findings?pageSize=200&clusterId=${alpha}&namespace=payments`).expect(
            200,
          )
        ).body,
      ).total;
      const result = findingsReportResultSchema.parse(
        (
          await sendReport({
            clusterId: alpha,
            namespace: 'payments',
            severity: 'CRITICAL,HIGH',
            to: 'Team@Sub.Example.com',
            note: 'Please patch this week.',
          }).expect(201)
        ).body,
      );
      expect(result.rows).toBe(expected);
      const mail = smtp.messages.at(-1);
      expect(mail?.to.map((to) => to.toLowerCase())).toEqual(['team@sub.example.com']);
      expect(mail?.raw).toContain('alpha/payments');
      expect(mail?.raw).toContain('Please patch this week.');
      expect(mail?.raw).toContain('https://vulnfleet.example.com/findings?clusterId=');
      expect(mail?.raw).toContain('text/csv');
      // HTML body with the table of the most severe findings, and a plain-text alternative.
      expect(mail?.raw).toContain('multipart/alternative');
      expect(mail?.raw).toContain('text/html');
      expect(mail?.raw).toContain('Open the full report in Vulnfleet');
      expect(mail?.raw).toContain('CVE-2099-0001');
      expect(mail?.raw).toMatch(/filename="?vulnfleet-findings-alpha-payments-/);
      const audit = JSON.stringify(
        (await get('/api/v1/admin/audit-events?action=report.emailed').expect(200)).body,
      );
      expect(audit).toContain('Team@Sub.Example.com');
      expect(audit).toContain('payments');
    });

    it('need both a cluster and a namespace, and a valid address', async () => {
      await sendReport({ namespace: 'payments', to: 'a@example.com' }).expect(400);
      await sendReport({ clusterId: alpha, to: 'a@example.com' }).expect(400);
      await sendReport({ clusterId: alpha, namespace: '', to: 'a@example.com' }).expect(400);
      await sendReport({ clusterId: alpha, namespace: 'payments', to: 'nobody' }).expect(400);
      await sendReport({
        clusterId: alpha,
        namespace: 'payments',
        to: 'a@example.com, b@example.com',
      }).expect(400);
      await sendReport({
        clusterId: alpha,
        namespace: 'payments',
        to: 'a@example.com',
        note: 'x'.repeat(501),
      }).expect(400);
    });

    it('only go to the allowed domains', async () => {
      await sendReport({ clusterId: alpha, namespace: 'payments', to: 'a@evil.test' }).expect(422);
      await sendReport({
        clusterId: alpha,
        namespace: 'payments',
        to: 'a@notexample.com',
      }).expect(422);
    });

    it('only cover what the caller can see', async () => {
      // A user granted another namespace cannot email this one: it is not found.
      await sendReport(
        { clusterId: alpha, namespace: 'payments', to: 'a@example.com' },
        { 'X-Vulnfleet-Dev-Grants': `${alpha}/shop` },
      ).expect(404);
      await sendReport(
        { clusterId: alpha, namespace: 'payments', to: 'a@example.com' },
        { 'X-Vulnfleet-Dev-Grants': 'none' },
      ).expect(404);
      await sendReport({
        clusterId: '00000000-0000-4000-8000-000000000000',
        namespace: 'payments',
        to: 'a@example.com',
      }).expect(404);
      const count = smtp.messages.length;
      await sendReport(
        { clusterId: alpha, namespace: 'shop', to: 'a@example.com' },
        { 'X-Vulnfleet-Dev-Grants': `${alpha}/shop` },
      ).expect(201);
      expect(smtp.messages.length).toBe(count + 1);
      expect(smtp.messages.at(-1)?.raw).not.toContain(',payments,');
    });

    it('report an SMTP failure as 502, with the reason in the audit log only', async () => {
      smtp.reject = 'Relay denied';
      const response = await sendReport({
        clusterId: alpha,
        namespace: 'payments',
        to: 'a@example.com',
      }).expect(502);
      smtp.reject = null;
      expect(JSON.stringify(response.body)).not.toContain('Relay denied');
      const audit = JSON.stringify(
        (await get('/api/v1/admin/audit-events?action=report.emailed').expect(200)).body,
      );
      expect(audit).toContain('Relay denied');
    });

    it('are limited per user and hour', async () => {
      // Six reports in the last hour so far (two by the restricted user, who has its own
      // label in development): the next ones of the admin are refused once at the limit.
      let status = 201;
      for (let i = 0; i < 6 && status === 201; i += 1) {
        status = (
          await sendReport({ clusterId: alpha, namespace: 'payments', to: 'a@example.com' })
        ).status;
      }
      expect(status).toBe(429);
    });

    it('are refused above the size limits', async () => {
      const small = await createTestApp(database.url, { EMAIL_REPORT_MAX_ROWS: '1' });
      try {
        await request(small.server)
          .post('/api/v1/findings/email')
          .set({ ...CSRF, 'X-Vulnfleet-Dev-Grants': alpha })
          .send({ clusterId: alpha, namespace: 'payments', to: 'a@example.com' })
          .expect(422);
      } finally {
        await small.app.close();
      }
    });
  });
});
