import request from 'supertest';
import type pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { authConfigSchema, currentUserSchema, logoutResultSchema } from '@vulnfleet/shared';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import { startFakeOidc, type FakeOidc } from '../helpers/fake-oidc.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const PUBLIC_URL = 'http://portal.localhost:8080';
const ALICE = {
  sub: 'alice-sub-0001',
  preferred_username: 'alice',
  name: 'Alice Admin',
  email: 'alice@example.com',
};
const BOB = { sub: 'bob-sub-0002', preferred_username: 'bob', name: 'Bob Viewer' };
const BACKCHANNEL_EVENT = { 'http://schemas.openid.net/event/backchannel-logout': {} };

describe('single sign-on with OpenID Connect (fake provider)', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let sql: pg.Client;
  let idp: FakeOidc;

  /** Runs the browser side of the authorization code flow. */
  const signIn = async (
    user: typeof ALICE | typeof BOB,
    options: { returnTo?: string; nonce?: string; tamperState?: boolean } = {},
  ) => {
    const agent = request.agent(testApp.server);
    const start = await agent
      .get('/api/v1/auth/oidc/login')
      .query(options.returnTo ? { returnTo: options.returnTo } : {})
      .expect(302);
    const authorizeUrl = String(start.headers['location']);
    const { code, state, sid } = idp.approve(
      authorizeUrl,
      user,
      options.nonce ? { nonce: options.nonce } : {},
    );
    // The flow cookie is scoped to /api/v1/auth/oidc; supertest's agent honors the path.
    const callback = await agent
      .get('/api/v1/auth/oidc/callback')
      .query({ code, state: options.tamperState ? `${state}x` : state, iss: idp.issuer })
      .expect(302);
    return { agent, authorizeUrl, callback, sid };
  };

  beforeAll(async () => {
    idp = await startFakeOidc();
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL,
      SESSION_COOKIE_SECURE: 'false',
      OIDC_ENABLED: 'true',
      OIDC_ISSUER_URL: idp.issuer,
      OIDC_CLIENT_ID: idp.clientId,
      OIDC_CLIENT_SECRET: idp.clientSecret,
      OIDC_DISPLAY_NAME: 'Company SSO',
      BOOTSTRAP_ADMIN_SUBS: ALICE.sub,
    });
    sql = await sqlClient(database.url);
  });

  afterAll(async () => {
    await sql.end();
    await testApp.app.close();
    await database.drop();
    await idp.close();
  });

  beforeEach(async () => {
    await sql.query('DELETE FROM users; DELETE FROM oidc_login_flows; DELETE FROM audit_events;');
  });

  it('offers both local and single sign-on', async () => {
    const res = await request(testApp.server).get('/api/v1/auth/config').expect(200);
    expect(authConfigSchema.parse(res.body)).toEqual({
      mode: 'session',
      localLogin: true,
      oidc: { displayName: 'Company SSO' },
    });
  });

  it('sends the browser to the provider with PKCE S256, state and nonce', async () => {
    const res = await request(testApp.server).get('/api/v1/auth/oidc/login').expect(302);
    const url = new URL(String(res.headers['location']));
    expect(url.origin).toBe(idp.issuer);
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.get('state')).toBeTruthy();
    expect(url.searchParams.get('nonce')).toBeTruthy();
    expect(url.searchParams.get('redirect_uri')).toBe(`${PUBLIC_URL}/api/v1/auth/oidc/callback`);
    const cookie = String(res.headers['set-cookie']);
    expect(cookie).toMatch(/vulnfleet_oidc_flow=.*Path=\/api\/v1\/auth\/oidc.*HttpOnly/);
    // The flow is stored by the hash of its cookie, with the verifier server-side only.
    const { rows } = await sql.query<{ id: string }>('SELECT id FROM oidc_login_flows');
    expect(rows[0]?.id).toMatch(/^[0-9a-f]{64}$/);
    expect(url.search).not.toContain(rows[0]?.id ?? 'x');
  });

  it('signs in, creates the user and makes BOOTSTRAP_ADMIN_SUBS admins', async () => {
    const { agent, callback } = await signIn(ALICE, { returnTo: '/findings?severity=CRITICAL' });
    expect(callback.headers['location']).toBe('/findings?severity=CRITICAL');
    const me = currentUserSchema.parse((await agent.get('/api/v1/auth/me').expect(200)).body);
    expect(me).toMatchObject({
      username: 'alice',
      displayName: 'Alice Admin',
      email: 'alice@example.com',
      provider: 'oidc',
      isPlatformAdmin: true,
      mustChangePassword: false,
    });
    await agent.get('/api/v1/admin/users').expect(200);

    // The id_token is stored encrypted, never in clear.
    const { rows } = await sql.query<{ idTokenCiphertext: Buffer | null; oidcSid: string }>(
      'SELECT "idTokenCiphertext", "oidcSid" FROM sessions',
    );
    expect(rows[0]?.idTokenCiphertext?.length).toBeGreaterThan(100);
    expect(rows[0]?.idTokenCiphertext?.toString('utf8')).not.toMatch(/^eyJ/);
  });

  it('other users sign in without admin rights or data', async () => {
    const { agent } = await signIn(BOB);
    const me = currentUserSchema.parse((await agent.get('/api/v1/auth/me').expect(200)).body);
    expect(me.isPlatformAdmin).toBe(false);
    await agent.get('/api/v1/admin/users').expect(403);
    expect((await agent.get('/api/v1/overview').expect(200)).body.clusters).toEqual([]);
  });

  it('refuses open redirects', async () => {
    for (const returnTo of [
      '//evil.example/x',
      'https://evil.example',
      '/\\evil.example',
      '/api/v1/admin/users',
    ]) {
      const { callback } = await signIn(BOB, { returnTo });
      expect(callback.headers['location']).toBe('/');
    }
  });

  it('rejects a wrong state, a wrong nonce and a replayed flow', async () => {
    const wrongState = await signIn(BOB, { tamperState: true });
    expect(wrongState.callback.headers['location']).toBe('/login?error=sso_failed');
    await wrongState.agent.get('/api/v1/auth/me').expect(401);

    const wrongNonce = await signIn(BOB, { nonce: 'attacker-nonce' });
    expect(wrongNonce.callback.headers['location']).toBe('/login?error=sso_failed');

    const noFlow = await request(testApp.server)
      .get('/api/v1/auth/oidc/callback?code=abc&state=def')
      .expect(302);
    expect(noFlow.headers['location']).toBe('/login?error=sso_failed');
    expect((await sql.query('SELECT 1 FROM sessions')).rowCount).toBe(0);
    const { rows } = await sql.query<{ details: { reason: string } }>(
      "SELECT details FROM audit_events WHERE action = 'user.login_failed' ORDER BY id",
    );
    expect(rows.map((row) => row.details.reason)).toEqual([
      'callback_rejected',
      'callback_rejected',
      'missing_or_expired_flow',
    ]);
  });

  it('a disabled single sign-on user cannot get a session', async () => {
    await signIn(BOB);
    await sql.query(`UPDATE users SET disabled = true WHERE subject = $1`, [BOB.sub]);
    const { agent, callback } = await signIn(BOB);
    expect(callback.headers['location']).toBe('/login?error=sso_denied');
    await agent.get('/api/v1/auth/me').expect(401);
  });

  it('logout returns the provider logout URL with the id_token hint', async () => {
    const { agent } = await signIn(ALICE);
    const res = await agent.post('/api/v1/auth/logout').set(CSRF).expect(200);
    const { redirectUrl } = logoutResultSchema.parse(res.body);
    const url = new URL(redirectUrl ?? '');
    expect(`${url.origin}${url.pathname}`).toBe(`${idp.issuer}/logout`);
    expect(url.searchParams.get('id_token_hint')).toMatch(/^eyJ/);
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe(`${PUBLIC_URL}/login`);
    await agent.get('/api/v1/auth/me').expect(401);
  });

  it('back-channel logout ends the matching session only, and only with a valid token', async () => {
    const alice = await signIn(ALICE);
    const bob = await signIn(BOB);
    const post = (token: string) =>
      request(testApp.server)
        .post('/api/v1/auth/oidc/backchannel-logout')
        .type('form')
        .send({ logout_token: token });

    await post(await idp.logoutToken({ sid: alice.sid, events: BACKCHANNEL_EVENT }, true)).expect(
      400,
    );
    await post(await idp.logoutToken({ sid: alice.sid })).expect(400); // no event
    await post(
      await idp.logoutToken({ sid: alice.sid, events: BACKCHANNEL_EVENT, nonce: 'x' }),
    ).expect(400);
    await alice.agent.get('/api/v1/auth/me').expect(200);

    await post(await idp.logoutToken({ sid: alice.sid, events: BACKCHANNEL_EVENT })).expect(200);
    await alice.agent.get('/api/v1/auth/me').expect(401);
    await bob.agent.get('/api/v1/auth/me').expect(200);

    await post(await idp.logoutToken({ sub: BOB.sub, events: BACKCHANNEL_EVENT })).expect(200);
    await bob.agent.get('/api/v1/auth/me').expect(401);
  });

  it('BOOTSTRAP_ADMIN_SUBS users cannot be demoted from the portal', async () => {
    const { agent } = await signIn(ALICE);
    await signIn(BOB);
    const { rows } = await sql.query<{ id: string; subject: string }>(
      'SELECT id, subject FROM users',
    );
    const bob = rows.find((row) => row.subject === BOB.sub);
    const alice = rows.find((row) => row.subject === ALICE.sub);
    await agent
      .patch(`/api/v1/admin/users/${bob?.id ?? ''}`)
      .set(CSRF)
      .send({ isPlatformAdmin: true })
      .expect(200);
    // Bob is now an admin and tries to demote Alice.
    const bobAgent = (await signIn(BOB)).agent;
    await bobAgent
      .patch(`/api/v1/admin/users/${alice?.id ?? ''}`)
      .set(CSRF)
      .send({ isPlatformAdmin: false })
      .expect(422);
    await bobAgent
      .patch(`/api/v1/admin/users/${alice?.id ?? ''}`)
      .set(CSRF)
      .send({ displayName: 'Renamed' })
      .expect(422);
  });
});
