import type pg from 'pg';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { auditEventListSchema, BRAND, brandingSchema } from '@vulnfleet/shared';
import { SYSTEM_ACTOR } from '../../src/auth/principal.js';
import { BrandingService } from '../../src/branding/branding.service.js';
import { UsersService } from '../../src/users/users.service.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';
import {
  icoWithPng,
  jpegHeader,
  makePng,
  pngHeaderOnly,
  SVG_WITH_SCRIPT,
} from '../helpers/images.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const PASSWORD = 'branding-test-password-1';
const SETTINGS = {
  productName: 'Acme Security Portal',
  tagline: 'All our clusters, one view.',
  accentColor: '#2563eb',
  defaultTheme: 'dark',
  loginMessage: 'Authorized use only.\nQuestions: #sec-platform.',
};

describe('branding', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let sql: pg.Client;
  let admin: ReturnType<typeof request.agent>;
  let viewer: ReturnType<typeof request.agent>;
  const anonymous = () => request(testApp.server);

  const signIn = async (username: string) => {
    const agent = request.agent(testApp.server);
    await agent
      .post('/api/v1/auth/login')
      .set(CSRF)
      .send({ username, password: PASSWORD })
      .expect(204);
    return agent;
  };
  const upload = (kind: string, body: Buffer, type = 'application/octet-stream') =>
    admin
      .put(`/api/v1/admin/branding/assets/${kind}`)
      .set(CSRF)
      .set('Content-Type', type)
      .send(body);
  const audit = async (prefix: string) =>
    auditEventListSchema.parse(
      (await admin.get(`/api/v1/admin/audit-events?action=${prefix}`).expect(200)).body,
    ).items;

  beforeAll(async () => {
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL: 'http://portal.localhost:8080',
      SESSION_COOKIE_SECURE: 'false',
    });
    sql = await sqlClient(database.url);
    const users = testApp.app.get(UsersService);
    const base = { email: null, password: PASSWORD, mustChangePassword: false };
    await users.createLocal(
      { ...base, username: 'admin', displayName: 'Admin', isPlatformAdmin: true },
      { principal: SYSTEM_ACTOR },
    );
    await users.createLocal(
      { ...base, username: 'viewer', displayName: 'Viewer', isPlatformAdmin: false },
      { principal: SYSTEM_ACTOR },
    );
    admin = await signIn('admin');
    viewer = await signIn('viewer');
  });

  afterAll(async () => {
    await sql.end();
    await testApp.app.close();
    await database.drop();
  });

  beforeEach(async () => {
    await sql.query('DELETE FROM branding; DELETE FROM branding_assets; DELETE FROM audit_events;');
  });

  it('serves the built-in branding to anyone, before sign-in', async () => {
    const response = await anonymous().get('/api/v1/branding').expect(200);
    expect(brandingSchema.parse(response.body)).toEqual({
      productName: BRAND.name,
      tagline: BRAND.tagline,
      accentColor: null,
      accentForeground: null,
      defaultTheme: 'system',
      loginMessage: null,
      footerText: null,
      showFooter: true,
      logoLightUrl: null,
      logoDarkUrl: null,
      faviconUrl: null,
      customized: false,
      updatedAt: null,
    });
  });

  it('lets a platform admin change the settings, and records it', async () => {
    const body = brandingSchema.parse(
      (await admin.put('/api/v1/admin/branding').set(CSRF).send(SETTINGS).expect(200)).body,
    );
    expect(body).toMatchObject({ ...SETTINGS, accentForeground: '#ffffff', customized: true });
    expect(
      brandingSchema.parse((await anonymous().get('/api/v1/branding').expect(200)).body),
    ).toEqual(body);
    const [event] = await audit('branding.');
    expect(event).toMatchObject({
      action: 'branding.updated',
      actorLabel: 'admin',
      details: {
        changed: ['productName', 'tagline', 'accentColor', 'defaultTheme', 'loginMessage'],
        productName: SETTINGS.productName,
        loginMessageLength: SETTINGS.loginMessage.length,
      },
    });
  });

  it('stores the footer text or hides the footer, and records it', async () => {
    const body = brandingSchema.parse(
      (
        await admin
          .put('/api/v1/admin/branding')
          .set(CSRF)
          .send({
            ...SETTINGS,
            footerText: '  © Acme Corp · Internal use only  ',
            showFooter: false,
          })
          .expect(200)
      ).body,
    );
    expect(body).toMatchObject({
      footerText: '© Acme Corp · Internal use only',
      showFooter: false,
    });
    const [event] = await audit('branding.');
    expect(event?.details).toMatchObject({
      changed: expect.arrayContaining(['footerText', 'showFooter']) as unknown,
      footerText: '© Acme Corp · Internal use only',
      showFooter: false,
    });

    // Without the new fields (a 0.3 client): the built-in footer, shown.
    const again = brandingSchema.parse(
      (await admin.put('/api/v1/admin/branding').set(CSRF).send(SETTINGS).expect(200)).body,
    );
    expect(again).toMatchObject({ footerText: null, showFooter: true });

    // Hiding the footer alone counts as a customization (reset brings it back).
    await sql.query('DELETE FROM branding');
    const hidden = brandingSchema.parse(
      (
        await admin
          .put('/api/v1/admin/branding')
          .set(CSRF)
          .send({
            productName: BRAND.name,
            tagline: BRAND.tagline,
            accentColor: null,
            defaultTheme: 'system',
            loginMessage: null,
            showFooter: false,
          })
          .expect(200)
      ).body,
    );
    expect(hidden).toMatchObject({ customized: true, showFooter: false, footerText: null });

    await admin
      .put('/api/v1/admin/branding')
      .set(CSRF)
      .send({ ...SETTINGS, footerText: 'line one\nline two' })
      .expect(400);
    await admin
      .put('/api/v1/admin/branding')
      .set(CSRF)
      .send({ ...SETTINGS, footerText: 'x'.repeat(201) })
      .expect(400);
  });

  it('refuses invalid settings, low-contrast colors, viewers, and requests without CSRF', async () => {
    const tooLight = await admin
      .put('/api/v1/admin/branding')
      .set(CSRF)
      .send({ ...SETTINGS, accentColor: '#fde68a' })
      .expect(400);
    expect(JSON.stringify(tooLight.body)).toMatch(/Too light/);
    await admin
      .put('/api/v1/admin/branding')
      .set(CSRF)
      .send({ ...SETTINGS, productName: '' })
      .expect(400);
    await viewer.put('/api/v1/admin/branding').set(CSRF).send(SETTINGS).expect(403);
    await anonymous().put('/api/v1/admin/branding').set(CSRF).send(SETTINGS).expect(401);
    await admin.put('/api/v1/admin/branding').send(SETTINGS).expect(403);
    expect(await audit('branding.')).toEqual([]);
  });

  it('stores images whose bytes are PNG, JPEG, or ICO and serves them with safe headers', async () => {
    const logo = makePng(160, 40, [37, 99, 235]);
    const branding = brandingSchema.parse(
      (await upload('logo-light', logo, 'image/png').expect(200)).body,
    );
    expect(branding.logoLightUrl).toMatch(
      /^\/api\/v1\/branding\/assets\/logo-light\?v=[0-9a-f]{16}$/,
    );
    await upload('logo-dark', jpegHeader(320, 80), 'image/jpeg').expect(200);
    await upload('favicon', icoWithPng(32), 'image/x-icon').expect(200);

    const served = await anonymous()
      .get(branding.logoLightUrl ?? '')
      .expect(200);
    expect(served.headers['content-type']).toBe('image/png');
    expect(served.headers['x-content-type-options']).toBe('nosniff');
    expect(served.headers['content-security-policy']).toBe("default-src 'none'; sandbox");
    expect(Buffer.from(served.body as Buffer).equals(logo)).toBe(true);
    const etag = served.headers['etag'] ?? '';
    await anonymous()
      .get('/api/v1/branding/assets/logo-light')
      .set('If-None-Match', etag)
      .expect(304);

    // PDF reports print the light logo (paper is white).
    const printed = await testApp.app.get(BrandingService).pdfLogo();
    expect(printed?.data.equals(logo)).toBe(true);

    const [event] = await audit('branding.asset_uploaded');
    expect(event?.details).toMatchObject({
      kind: 'favicon',
      contentType: 'image/x-icon',
      width: 32,
    });
  });

  it('detects the type from the bytes and refuses SVG, HTML, oversized, and misplaced images', async () => {
    const svg = await upload('logo-light', SVG_WITH_SCRIPT, 'image/png').expect(415);
    expect(svg.body.detail).toMatch(/SVG is not accepted/);
    await upload(
      'logo-light',
      Buffer.from('<html><script>alert(1)</script></html>'),
      'image/png',
    ).expect(415);
    await upload('logo-light', pngHeaderOnly(5000, 100)).expect(415);
    await upload('logo-light', icoWithPng(32)).expect(415);
    await upload('favicon', jpegHeader(32, 32)).expect(415);
    const big = Buffer.concat([makePng(1, 1, [0, 0, 0]), Buffer.alloc(600 * 1024)]);
    const tooLarge = await upload('logo-light', big).expect(413);
    expect(tooLarge.body.detail).toMatch(/limit is 512 KB/);
    await upload('banner', makePng(1, 1, [0, 0, 0])).expect(404);
    await viewer
      .put('/api/v1/admin/branding/assets/logo-light')
      .set(CSRF)
      .set('Content-Type', 'image/png')
      .send(makePng(1, 1, [0, 0, 0]))
      .expect(403);
    await anonymous().get('/api/v1/branding/assets/logo-light').expect(404);
    expect(await audit('branding.')).toEqual([]);
  });

  it('removes an image, and resets everything to the defaults', async () => {
    await admin.put('/api/v1/admin/branding').set(CSRF).send(SETTINGS).expect(200);
    await upload('logo-light', makePng(10, 10, [0, 0, 0])).expect(200);
    await upload('favicon', makePng(32, 32, [0, 0, 0])).expect(200);

    const removed = brandingSchema.parse(
      (await admin.delete('/api/v1/admin/branding/assets/favicon').set(CSRF).expect(200)).body,
    );
    expect(removed.faviconUrl).toBeNull();
    expect(removed.logoLightUrl).not.toBeNull();

    const reset = brandingSchema.parse(
      (await admin.post('/api/v1/admin/branding/reset').set(CSRF).expect(200)).body,
    );
    expect(reset).toMatchObject({ productName: BRAND.name, customized: false, logoLightUrl: null });
    const actions = (await audit('branding.')).map((event) => event.action);
    expect(actions).toEqual(
      expect.arrayContaining(['branding.reset', 'branding.asset_removed', 'branding.updated']),
    );
  });
});
