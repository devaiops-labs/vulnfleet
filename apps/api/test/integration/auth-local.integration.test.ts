import request from 'supertest';
import type pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  authConfigSchema,
  currentUserSchema,
  problemDetailsSchema,
  userListSchema,
  userSchema,
} from '@vulnfleet/shared';
import { SYSTEM_ACTOR } from '../../src/auth/principal.js';
import { UsersService } from '../../src/users/users.service.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const ADMIN_PASSWORD = 'admin-password-0123';
const CAROL_PASSWORD = 'carol-temporary-pass';
const PUBLIC_URL = 'http://portal.localhost:8080';

describe('local accounts and sessions (AUTH_MODE=session)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let sql: pg.Client;
  const api = () => request(testApp.server);

  const signIn = async (username: string, password: string) => {
    const agent = request.agent(testApp.server);
    const res = await agent.post('/api/v1/auth/login').set(CSRF).send({ username, password });
    return { agent, res };
  };

  const adminAgent = async () => {
    const { agent, res } = await signIn('admin', ADMIN_PASSWORD);
    expect(res.status).toBe(204);
    return agent;
  };

  beforeAll(async () => {
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL,
      SESSION_COOKIE_SECURE: 'false',
      LOGIN_MAX_FAILURES: '3',
    });
    sql = await sqlClient(database.url);
  });

  afterAll(async () => {
    await sql.end();
    await testApp.app.close();
    await database.drop();
  });

  beforeEach(async () => {
    await sql.query('DELETE FROM users');
    await testApp.app.get(UsersService).createLocal(
      {
        username: 'admin',
        displayName: 'Admin',
        email: null,
        password: ADMIN_PASSWORD,
        isPlatformAdmin: true,
        mustChangePassword: false,
      },
      { principal: SYSTEM_ACTOR },
    );
    await sql.query('DELETE FROM audit_events');
  });

  it('describes the sign-in methods without a session', async () => {
    const res = await api().get('/api/v1/auth/config').expect(200);
    expect(authConfigSchema.parse(res.body)).toEqual({
      mode: 'session',
      localLogin: true,
      oidc: null,
    });
  });

  it('signs in, sets a hardened cookie and stores only its hash', async () => {
    const { agent, res } = await signIn('ADMIN', ADMIN_PASSWORD); // case-insensitive
    expect(res.status).toBe(204);
    const cookie = String(res.headers['set-cookie']);
    expect(cookie).toMatch(/^vulnfleet_session=[A-Za-z0-9_-]{43};/);
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/SameSite=Lax/);
    expect(cookie).toMatch(/Path=\//);
    const token = /vulnfleet_session=([^;]+)/.exec(cookie)?.[1] ?? '';

    const { rows } = await sql.query<{ id: string }>('SELECT id FROM sessions');
    expect(rows).toHaveLength(1);
    expect(rows[0]?.id).toMatch(/^[0-9a-f]{64}$/);
    expect(rows[0]?.id).not.toContain(token);

    const me = currentUserSchema.parse((await agent.get('/api/v1/auth/me').expect(200)).body);
    expect(me).toMatchObject({ username: 'admin', provider: 'local', isPlatformAdmin: true });
    await agent.get('/api/v1/admin/clusters').expect(200);
  });

  it('answers every failed sign-in the same way and audits it', async () => {
    const unknown = await signIn('nobody', 'whatever-password');
    const wrong = await signIn('admin', 'wrong-password-123');
    for (const res of [unknown.res, wrong.res]) {
      expect(res.status).toBe(401);
      expect(problemDetailsSchema.parse(res.body).detail).toBe('Invalid username or password');
      expect(res.headers['set-cookie']).toBeUndefined();
    }
    const { rows } = await sql.query<{ action: string; details: { reason: string } }>(
      "SELECT action, details FROM audit_events WHERE action = 'user.login_failed' ORDER BY id",
    );
    expect(rows.map((row) => row.details.reason)).toEqual(['unknown_user', 'bad_password']);
    expect(JSON.stringify(rows)).not.toContain('wrong-password-123');
  });

  it('locks the account after repeated failures, even for the right password', async () => {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      expect((await signIn('admin', 'wrong-password-123')).res.status).toBe(401);
    }
    expect((await signIn('admin', ADMIN_PASSWORD)).res.status).toBe(401);
    await sql.query('UPDATE users SET "lockedUntil" = now() - interval \'1 second\'');
    expect((await signIn('admin', ADMIN_PASSWORD)).res.status).toBe(204);
  });

  it('refuses sign-in without the CSRF header or from a foreign origin', async () => {
    const body = { username: 'admin', password: ADMIN_PASSWORD };
    await api().post('/api/v1/auth/login').send(body).expect(403);
    await api()
      .post('/api/v1/auth/login')
      .set({ ...CSRF, Origin: 'https://evil.example' })
      .send(body)
      .expect(403);
    await api()
      .post('/api/v1/auth/login')
      .set({ ...CSRF, Origin: PUBLIC_URL })
      .send(body)
      .expect(204);
  });

  it('rejects forged, expired and idle sessions', async () => {
    await api()
      .get('/api/v1/auth/me')
      .set('Cookie', 'vulnfleet_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
      .expect(401);
    const agent = await adminAgent();
    await sql.query('UPDATE sessions SET "lastSeenAt" = now() - interval \'31 minutes\'');
    await agent.get('/api/v1/auth/me').expect(401);
    expect((await sql.query('SELECT 1 FROM sessions')).rowCount).toBe(0);

    const again = await adminAgent();
    await sql.query('UPDATE sessions SET "expiresAt" = now() - interval \'1 second\'');
    await again.get('/api/v1/auth/me').expect(401);
  });

  it('logs out: the session ends server-side and the cookie is cleared', async () => {
    const agent = await adminAgent();
    const res = await agent.post('/api/v1/auth/logout').set(CSRF).expect(200);
    expect(res.body).toEqual({ redirectUrl: null });
    expect(String(res.headers['set-cookie'])).toMatch(/vulnfleet_session=;/);
    await agent.get('/api/v1/auth/me').expect(401);
    const { rows } = await sql.query<{ action: string }>(
      'SELECT action FROM audit_events ORDER BY id',
    );
    expect(rows.map((row) => row.action)).toEqual(['user.login', 'user.logout']);
  });

  describe('user administration', () => {
    const createCarol = async (agent: ReturnType<typeof request.agent>) =>
      userSchema.parse(
        (
          await agent
            .post('/api/v1/admin/users')
            .set(CSRF)
            .send({ username: 'carol', displayName: 'Carol', password: CAROL_PASSWORD })
            .expect(201)
        ).body,
      );

    it('creates a local user who must change the password first', async () => {
      const admin = await adminAgent();
      const carol = await createCarol(admin);
      expect(carol).toMatchObject({
        provider: 'local',
        mustChangePassword: true,
        isPlatformAdmin: false,
      });
      expect(JSON.stringify(carol)).not.toContain(CAROL_PASSWORD);

      const { agent } = await signIn('carol', CAROL_PASSWORD);
      const me = currentUserSchema.parse((await agent.get('/api/v1/auth/me').expect(200)).body);
      expect(me.mustChangePassword).toBe(true);
      const blocked = await agent.get('/api/v1/overview').expect(403);
      expect(problemDetailsSchema.parse(blocked.body).detail).toBe('Password change required');

      await agent
        .post('/api/v1/auth/password')
        .set(CSRF)
        .send({ currentPassword: 'not-the-password', newPassword: 'carol-new-password-1' })
        .expect(400);
      await agent
        .post('/api/v1/auth/password')
        .set(CSRF)
        .send({ currentPassword: CAROL_PASSWORD, newPassword: 'short' })
        .expect(400);
      await agent
        .post('/api/v1/auth/password')
        .set(CSRF)
        .send({ currentPassword: CAROL_PASSWORD, newPassword: 'carol-new-password-1' })
        .expect(204);

      // Signed in, no grants yet (groups arrive in Phase 4): no data, no admin.
      const overview = await agent.get('/api/v1/overview').expect(200);
      expect(overview.body.clusters).toEqual([]);
      await agent.get('/api/v1/admin/users').expect(403);
      expect((await signIn('carol', 'carol-new-password-1')).res.status).toBe(204);

      const hash = await sql.query<{ passwordHash: string }>(
        `SELECT "passwordHash" FROM users WHERE username = 'carol'`,
      );
      expect(hash.rows[0]?.passwordHash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    });

    it('rejects duplicate usernames regardless of case and weak passwords', async () => {
      const admin = await adminAgent();
      await createCarol(admin);
      await admin
        .post('/api/v1/admin/users')
        .set(CSRF)
        .send({ username: 'Carol', displayName: 'Other', password: CAROL_PASSWORD })
        .expect(409);
      const same = await admin
        .post('/api/v1/admin/users')
        .set(CSRF)
        .send({ username: 'dave.example1', displayName: 'Dave', password: 'dave.example1' })
        .expect(400);
      expect(JSON.stringify(same.body)).toContain('Must not be the same as the username');
    });

    it('disabling a user ends their sessions immediately', async () => {
      const admin = await adminAgent();
      const carol = await createCarol(admin);
      const { agent } = await signIn('carol', CAROL_PASSWORD);
      await agent.get('/api/v1/auth/me').expect(200);

      await admin
        .patch(`/api/v1/admin/users/${carol.id}`)
        .set(CSRF)
        .send({ disabled: true })
        .expect(200);
      await agent.get('/api/v1/auth/me').expect(401);
      expect((await signIn('carol', CAROL_PASSWORD)).res.status).toBe(401);
    });

    it('a password reset unlocks the account and ends its sessions', async () => {
      const admin = await adminAgent();
      const carol = await createCarol(admin);
      const { agent } = await signIn('carol', CAROL_PASSWORD);
      await sql.query(`UPDATE users SET "lockedUntil" = now() + interval '1 hour' WHERE id = $1`, [
        carol.id,
      ]);
      const reset = userSchema.parse(
        (
          await admin
            .post(`/api/v1/admin/users/${carol.id}/password`)
            .set(CSRF)
            .send({ password: 'carol-reset-password' })
            .expect(201)
        ).body,
      );
      expect(reset.locked).toBe(false);
      await agent.get('/api/v1/auth/me').expect(401);
      expect((await signIn('carol', 'carol-reset-password')).res.status).toBe(204);
    });

    it('protects the last admin and the caller’s own account', async () => {
      const admin = await adminAgent();
      const me = currentUserSchema.parse((await admin.get('/api/v1/auth/me')).body);
      await admin
        .patch(`/api/v1/admin/users/${me.id ?? ''}`)
        .set(CSRF)
        .send({ disabled: true })
        .expect(422);
      await admin
        .patch(`/api/v1/admin/users/${me.id ?? ''}`)
        .set(CSRF)
        .send({ isPlatformAdmin: false })
        .expect(422);
    });

    it('lists and searches users, never exposing password hashes', async () => {
      const admin = await adminAgent();
      await createCarol(admin);
      const list = userListSchema.parse(
        (await admin.get('/api/v1/admin/users?search=car').expect(200)).body,
      );
      expect(list.items.map((user) => user.username)).toEqual(['carol']);
      const raw = JSON.stringify((await admin.get('/api/v1/admin/users').expect(200)).body);
      expect(raw).not.toMatch(/argon2|passwordHash/);
    });

    it('audits user administration without secrets', async () => {
      const admin = await adminAgent();
      const carol = await createCarol(admin);
      await admin
        .patch(`/api/v1/admin/users/${carol.id}`)
        .set(CSRF)
        .send({ isPlatformAdmin: true })
        .expect(200);
      const { rows } = await sql.query<{ action: string; actorLabel: string; details: unknown }>(
        "SELECT action, \"actorLabel\", details FROM audit_events WHERE action LIKE 'user.%' AND action <> 'user.login' ORDER BY id",
      );
      expect(rows.map((row) => row.action)).toEqual(['user.created', 'user.updated']);
      expect(rows.every((row) => row.actorLabel === 'admin')).toBe(true);
      expect(JSON.stringify(rows)).not.toContain(CAROL_PASSWORD);
    });
  });
});
