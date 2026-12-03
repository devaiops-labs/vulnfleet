import { readFileSync } from 'node:fs';
import request from 'supertest';
import type pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  adminSsoSettingsSchema,
  authConfigSchema,
  currentUserSchema,
  ssoTestResultSchema,
} from '@vulnfleet/shared';
import { SYSTEM_ACTOR } from '../../src/auth/principal.js';
import { SsoSettingsService } from '../../src/sso/sso-settings.service.js';
import { UsersService } from '../../src/users/users.service.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { startFakeOidc, type FakeOidc } from '../helpers/fake-oidc.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const PUBLIC_URL = 'http://portal.localhost:8080';
const ADMIN_PASSWORD = 'local-admin-password-1';
const VIEWER_PASSWORD = 'local-viewer-password-1';
const SSO = '/api/v1/admin/settings/sso';
const USER = { sub: 'carol-sub-0003', preferred_username: 'carol', name: 'Carol' };

type Agent = ReturnType<typeof request.agent>;

async function createLocalUsers(testApp: TestApp): Promise<void> {
  const users = testApp.app.get(UsersService);
  for (const [username, password, isPlatformAdmin] of [
    ['admin', ADMIN_PASSWORD, true],
    ['viewer', VIEWER_PASSWORD, false],
  ] as const) {
    await users.createLocal(
      {
        username,
        displayName: username,
        email: null,
        password,
        isPlatformAdmin,
        mustChangePassword: false,
      },
      { principal: SYSTEM_ACTOR },
    );
  }
}

async function signInLocal(testApp: TestApp, username: string, password: string) {
  const agent = request.agent(testApp.server);
  const res = await agent.post('/api/v1/auth/login').set(CSRF).send({ username, password });
  return { agent, status: res.status };
}

async function signInSso(testApp: TestApp, idp: FakeOidc) {
  const agent = request.agent(testApp.server);
  const start = await agent.get('/api/v1/auth/oidc/login').expect(302);
  const { code, state } = idp.approve(String(start.headers['location']), USER);
  await agent.get('/api/v1/auth/oidc/callback').query({ code, state, iss: idp.issuer }).expect(302);
  return agent;
}

describe('single sign-on settings (System > Settings > Single sign on)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let sql: pg.Client;
  let idp: FakeOidc;
  let admin: Agent;

  const settings = (overrides: Record<string, unknown> = {}) => ({
    type: 'keycloak-oidc',
    enabled: true,
    issuerUrl: idp.issuer,
    clientId: idp.clientId,
    clientSecret: idp.clientSecret,
    buttonLabel: 'Sign in with Acme SSO',
    ...overrides,
  });

  beforeAll(async () => {
    idp = await startFakeOidc();
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL,
      SESSION_COOKIE_SECURE: 'false',
    });
    sql = await sqlClient(database.url);
    await createLocalUsers(testApp);
    const signedIn = await signInLocal(testApp, 'admin', ADMIN_PASSWORD);
    expect(signedIn.status).toBe(204);
    admin = signedIn.agent;
  });

  afterAll(async () => {
    await sql.end();
    await testApp.app.close();
    await database.drop();
    await idp.close();
  });

  beforeEach(async () => {
    await sql.query(
      "DELETE FROM sso_settings; DELETE FROM users WHERE provider = 'OIDC'; DELETE FROM audit_events;",
    );
  });

  it('is for platform admins only', async () => {
    const viewer = (await signInLocal(testApp, 'viewer', VIEWER_PASSWORD)).agent;
    await viewer.get(SSO).expect(403);
    await viewer.put(SSO).set(CSRF).send(settings()).expect(403);
    await viewer.post(`${SSO}/test`).set(CSRF).send(settings()).expect(403);
    await viewer.delete(SSO).set(CSRF).expect(403);
    await request(testApp.server).get(SSO).expect(401);
    expect((await sql.query('SELECT 1 FROM sso_settings')).rowCount).toBe(0);
  });

  it('lists the supported provider types and the URLs to register', async () => {
    const view = adminSsoSettingsSchema.parse((await admin.get(SSO).expect(200)).body);
    expect(view.supportedTypes.map((entry) => [entry.type, entry.label])).toEqual([
      ['keycloak-oidc', 'Keycloak (OpenID Connect)'],
    ]);
    expect(view.provider).toBeNull();
    expect(view.urls).toEqual({
      redirectUri: `${PUBLIC_URL}/api/v1/auth/oidc/callback`,
      postLogoutRedirectUri: `${PUBLIC_URL}/login`,
      backchannelLogoutUri: `${PUBLIC_URL}/api/v1/auth/oidc/backchannel-logout`,
      localSignInUrl: `${PUBLIC_URL}/login?local=1`,
    });
    expect(view.localLoginEnabled).toBe(true);
    // Nothing configured: the sign-in page offers local accounts only.
    expect(
      authConfigSchema.parse((await request(testApp.server).get('/api/v1/auth/config')).body),
    ).toEqual({ mode: 'session', localLogin: true, oidc: null });
    await request(testApp.server).get('/api/v1/auth/oidc/login').expect(404);
  });

  it('tests a connection: discovery, then the client credentials', async () => {
    const test = async (body: Record<string, unknown>) =>
      ssoTestResultSchema.parse(
        (await admin.post(`${SSO}/test`).set(CSRF).send(body).expect(200)).body,
      );
    const good = await test(settings());
    expect(good.ok).toBe(true);
    expect(good.steps.map((step) => [step.name, step.status])).toEqual([
      ['discovery', 'warning'], // the fake issuer has no /realms/<name> path
      ['client', 'ok'],
    ]);
    expect(good.provider?.issuer).toBe(idp.issuer);

    const wrongSecret = await test(settings({ clientSecret: 'wrong-secret' }));
    expect(wrongSecret.ok).toBe(false);
    expect(wrongSecret.steps[1]).toMatchObject({ name: 'client', status: 'error' });

    const unreachable = await test(settings({ issuerUrl: 'http://localhost:1/realms/x' }));
    expect(unreachable.ok).toBe(false);
    expect(unreachable.steps).toEqual([expect.objectContaining({ name: 'discovery' })]);

    // Cloud metadata and link-local addresses are never contacted.
    const metadata = await test(settings({ issuerUrl: 'https://169.254.169.254/realms/x' }));
    expect(metadata.steps[0]?.message).toMatch(/refused/);
    // Plain HTTP only for localhost; no credentials or query in the issuer.
    for (const issuerUrl of [
      'http://keycloak.example.com/realms/x',
      'https://user:pass@keycloak.example.com/realms/x',
      'https://keycloak.example.com/realms/x?a=1',
      'ftp://keycloak.example.com',
    ]) {
      await admin.post(`${SSO}/test`).set(CSRF).send(settings({ issuerUrl })).expect(400);
    }
  });

  it('enables only after a successful test, and never returns the client secret', async () => {
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ clientSecret: undefined }))
      .expect(422);
    const failed = await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ clientSecret: 'wrong-secret' }))
      .expect(422);
    expect(failed.body.detail).toMatch(/Connection test failed/);
    expect((await sql.query('SELECT 1 FROM sso_settings')).rowCount).toBe(0);
    // Saving it disabled does not need a working provider.
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ enabled: false, clientSecret: 'wrong-secret' }))
      .expect(200);

    const res = await admin.put(SSO).set(CSRF).send(settings()).expect(200);
    const view = adminSsoSettingsSchema.parse(res.body);
    expect(view.provider).toMatchObject({
      type: 'keycloak-oidc',
      enabled: true,
      issuerUrl: idp.issuer,
      clientId: idp.clientId,
      clientSecretSet: true,
      scopes: 'openid profile email',
      buttonLabel: 'Sign in with Acme SSO',
      autoRedirect: false,
      importedFromEnv: false,
    });
    const everything = JSON.stringify([res.body, (await admin.get(SSO)).body]);
    expect(everything).not.toContain(idp.clientSecret);

    // Encrypted at rest, and never in the audit log.
    const { rows } = await sql.query<{ clientSecretCiphertext: Buffer; keyVersion: string }>(
      'SELECT "clientSecretCiphertext", "clientSecretKeyVersion" AS "keyVersion" FROM sso_settings',
    );
    expect(rows[0]?.clientSecretCiphertext.toString('utf8')).not.toContain(idp.clientSecret);
    expect(rows[0]?.keyVersion).toBe('v1');
    const audit = await sql.query<{ action: string; details: unknown }>(
      "SELECT action, details FROM audit_events WHERE action LIKE 'sso.%' ORDER BY id",
    );
    expect(audit.rows.map((row) => row.action)).toEqual(['sso.updated', 'sso.updated']);
    expect(JSON.stringify(audit.rows)).not.toContain(idp.clientSecret);
    expect(JSON.stringify(audit.rows)).not.toContain('wrong-secret');
    expect(audit.rows[1]?.details).toMatchObject({
      changes: { enabled: { from: false, to: true }, clientCredential: 'replaced' },
    });

    // The sign-in page now offers the provider with the configured label.
    expect(
      authConfigSchema.parse((await request(testApp.server).get('/api/v1/auth/config')).body),
    ).toEqual({
      mode: 'session',
      localLogin: true,
      oidc: { buttonLabel: 'Sign in with Acme SSO', autoRedirect: false },
    });
    const user = currentUserSchema.parse(
      (await (await signInSso(testApp, idp)).get('/api/v1/auth/me').expect(200)).body,
    );
    expect(user).toMatchObject({ username: 'carol', provider: 'oidc', isPlatformAdmin: false });
  });

  it('keeps the stored secret when it is omitted, only for the same provider and client', async () => {
    await admin.put(SSO).set(CSRF).send(settings()).expect(200);
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ clientSecret: undefined, buttonLabel: 'Use company login' }))
      .expect(200);
    const test = await admin
      .post(`${SSO}/test`)
      .set(CSRF)
      .send(settings({ clientSecret: undefined }))
      .expect(200);
    expect(ssoTestResultSchema.parse(test.body).ok).toBe(true);
    // The stored secret is never sent to another server.
    await admin
      .post(`${SSO}/test`)
      .set(CSRF)
      .send(settings({ clientSecret: undefined, issuerUrl: 'http://localhost:1/realms/x' }))
      .expect(422);
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ clientSecret: undefined, clientId: 'another-client' }))
      .expect(422);
    expect(
      authConfigSchema.parse((await request(testApp.server).get('/api/v1/auth/config')).body).oidc
        ?.buttonLabel,
    ).toBe('Use company login');
  });

  it('redirects automatically only while enabled', async () => {
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ enabled: false, autoRedirect: true }))
      .expect(400);
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ autoRedirect: true }))
      .expect(200);
    const config = authConfigSchema.parse(
      (await request(testApp.server).get('/api/v1/auth/config')).body,
    );
    // The local form is hidden by the web app, never turned off: /login?local=1 still works.
    expect(config).toEqual({
      mode: 'session',
      localLogin: true,
      oidc: { buttonLabel: 'Sign in with Acme SSO', autoRedirect: true },
    });
    expect((await signInLocal(testApp, 'viewer', VIEWER_PASSWORD)).status).toBe(204);
  });

  it('turning single sign-on off or removing it ends its sessions', async () => {
    await admin.put(SSO).set(CSRF).send(settings()).expect(200);
    const sso = await signInSso(testApp, idp);
    await sso.get('/api/v1/auth/me').expect(200);
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ enabled: false, clientSecret: undefined }))
      .expect(200);
    await sso.get('/api/v1/auth/me').expect(401);
    await request(testApp.server).get('/api/v1/auth/oidc/login').expect(404);
    await admin.get('/api/v1/auth/me').expect(200); // local sessions are not affected

    await admin.put(SSO).set(CSRF).send(settings()).expect(200);
    const again = await signInSso(testApp, idp);
    await admin.delete(SSO).set(CSRF).expect(204);
    await again.get('/api/v1/auth/me').expect(401);
    await admin.delete(SSO).set(CSRF).expect(404);
    expect(adminSsoSettingsSchema.parse((await admin.get(SSO)).body).provider).toBeNull();
    // Users are kept, with their groups, for when it comes back.
    expect((await sql.query("SELECT 1 FROM users WHERE provider = 'OIDC'")).rowCount).toBe(1);
  });

  it('the command-line break glass disables single sign-on and its redirect', async () => {
    await admin
      .put(SSO)
      .set(CSRF)
      .send(settings({ autoRedirect: true }))
      .expect(200);
    const service = testApp.app.get(SsoSettingsService);
    expect(await service.disable({ principal: SYSTEM_ACTOR })).toBe(true);
    expect(await service.disable({ principal: SYSTEM_ACTOR })).toBe(false);
    const provider = adminSsoSettingsSchema.parse((await admin.get(SSO)).body).provider;
    expect(provider).toMatchObject({ enabled: false, autoRedirect: false });
  });
});

describe('LOCAL_LOGIN_ENABLED=false', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let idp: FakeOidc;

  beforeAll(async () => {
    idp = await startFakeOidc();
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL,
      SESSION_COOKIE_SECURE: 'false',
      LOCAL_LOGIN_ENABLED: 'false',
    });
    await createLocalUsers(testApp);
  });

  afterAll(async () => {
    await testApp.app.close();
    await database.drop();
    await idp.close();
  });

  it('keeps local accounts until single sign-on is enabled, then ends them', async () => {
    const { agent: admin, status } = await signInLocal(testApp, 'admin', ADMIN_PASSWORD);
    expect(status).toBe(204);
    await admin
      .put(SSO)
      .set(CSRF)
      .send({
        type: 'keycloak-oidc',
        enabled: true,
        issuerUrl: idp.issuer,
        clientId: idp.clientId,
        clientSecret: idp.clientSecret,
        buttonLabel: 'Sign in with Keycloak',
      })
      .expect(200);
    await admin.get('/api/v1/auth/me').expect(401);
    expect((await signInLocal(testApp, 'admin', ADMIN_PASSWORD)).status).toBe(403);
    expect(
      authConfigSchema.parse((await request(testApp.server).get('/api/v1/auth/config')).body),
    ).toMatchObject({ localLogin: false });
    // Break glass: once disabled (CLI), local accounts sign in again.
    await testApp.app.get(SsoSettingsService).disable({ principal: SYSTEM_ACTOR });
    expect((await signInLocal(testApp, 'admin', ADMIN_PASSWORD)).status).toBe(204);
  });
});

describe('upgrade from 0.2: OIDC_* variables', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let idp: FakeOidc;

  beforeAll(async () => {
    idp = await startFakeOidc();
    database = await createTestDatabase();
  });

  afterAll(async () => {
    await database.drop();
    await idp.close();
  });

  it('are imported once into the database, enabled, and then ignored', async () => {
    const env = {
      AUTH_MODE: 'session',
      PUBLIC_URL,
      SESSION_COOKIE_SECURE: 'false',
      OIDC_ENABLED: 'true',
      OIDC_ISSUER_URL: idp.issuer,
      OIDC_CLIENT_ID: idp.clientId,
      OIDC_CLIENT_SECRET: idp.clientSecret,
      OIDC_DISPLAY_NAME: 'Company SSO',
      BOOTSTRAP_ADMIN_SUBS: USER.sub,
    };
    const first = await createTestApp(database.url, env);
    const sql = await sqlClient(database.url);
    try {
      expect(
        authConfigSchema.parse((await request(first.server).get('/api/v1/auth/config')).body),
      ).toEqual({
        mode: 'session',
        localLogin: true,
        oidc: { buttonLabel: 'Sign in with Company SSO', autoRedirect: false },
      });
      // BOOTSTRAP_ADMIN_SUBS no longer makes anyone an admin.
      const me = currentUserSchema.parse(
        (await (await signInSso(first, idp)).get('/api/v1/auth/me').expect(200)).body,
      );
      expect(me.isPlatformAdmin).toBe(false);
      await first.app.close();

      // Changed in the portal; a restart with the same variables keeps the change.
      await sql.query(`UPDATE sso_settings SET "buttonLabel" = 'Changed in the portal'`);
      const second = await createTestApp(database.url, { ...env, OIDC_DISPLAY_NAME: 'Other' });
      const { rows } = await sql.query<{ buttonLabel: string; importedFromEnv: boolean }>(
        'SELECT "buttonLabel", "importedFromEnv" FROM sso_settings',
      );
      expect(rows).toEqual([{ buttonLabel: 'Changed in the portal', importedFromEnv: true }]);
      const audit = await sql.query("SELECT 1 FROM audit_events WHERE action = 'sso.imported'");
      expect(audit.rowCount).toBe(1);
      await second.app.close();
    } finally {
      await sql.end();
    }
  });
});

describe('0.3.0 migration: platform admins from BOOTSTRAP_ADMIN_SUBS', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let sql: pg.Client;
  // The statement of the migration that demotes automatic single sign-on admins.
  const migration = readFileSync(
    new URL(
      '../../prisma/migrations/20261203120000_v0_3_sso_settings/migration.sql',
      import.meta.url,
    ),
    'utf8',
  );
  const demotion = migration.slice(migration.indexOf('WITH demoted AS'));

  const user = (id: string, provider: string, username: string, admin: boolean) =>
    sql.query(
      `INSERT INTO users (id, provider, username, "displayName", "isPlatformAdmin", issuer, subject,
         "passwordHash", "updatedAt")
       VALUES ($1, $2, $3, $3, $4, $5, $6, $7, now())`,
      [
        id,
        provider,
        username,
        admin,
        provider === 'OIDC' ? 'https://kc.example.com/realms/x' : null,
        provider === 'OIDC' ? `${username}-sub` : null,
        provider === 'LOCAL' ? '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA' : null,
      ],
    );
  const admins = async () =>
    (
      await sql.query<{ username: string }>(
        'SELECT username FROM users WHERE "isPlatformAdmin" ORDER BY username',
      )
    ).rows.map((row) => row.username);

  beforeAll(async () => {
    database = await createTestDatabase();
    sql = await sqlClient(database.url);
  });

  afterAll(async () => {
    await sql.end();
    await database.drop();
  });

  beforeEach(async () => {
    await sql.query('DELETE FROM users; DELETE FROM audit_events;');
  });

  it('demotes automatic admins, keeps promoted ones, and never removes the last admin', async () => {
    const promoted = '00000000-0000-4000-8000-000000000003';
    await user('00000000-0000-4000-8000-000000000001', 'LOCAL', 'admin', true);
    await user('00000000-0000-4000-8000-000000000002', 'OIDC', 'alice', true);
    await user(promoted, 'OIDC', 'bob', true);
    await user('00000000-0000-4000-8000-000000000004', 'OIDC', 'carol', false);
    await sql.query(
      `INSERT INTO audit_events ("actorLabel", action, "targetType", "targetId", details)
       VALUES ('admin', 'user.updated', 'user', $1, $2)`,
      [promoted, { changes: { isPlatformAdmin: { from: false, to: true } } }],
    );
    await sql.query(demotion);
    expect(await admins()).toEqual(['admin', 'bob']);
    const { rows } = await sql.query<{ actorLabel: string; details: { username: string } }>(
      `SELECT "actorLabel", details FROM audit_events WHERE "actorLabel" = 'system'`,
    );
    expect(rows.map((row) => row.details.username)).toEqual(['alice']);
  });

  it('keeps single sign-on admins when no local admin would remain', async () => {
    await user('00000000-0000-4000-8000-000000000002', 'OIDC', 'alice', true);
    await sql.query(demotion);
    expect(await admins()).toEqual(['alice']);
  });
});
