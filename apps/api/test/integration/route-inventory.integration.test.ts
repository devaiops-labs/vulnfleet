import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ApiTokensService } from '../../src/api-tokens/api-tokens.service.js';
import { SYSTEM_ACTOR } from '../../src/auth/principal.js';
import { UsersService } from '../../src/users/users.service.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { createTestDatabase, sqlClient } from '../helpers/database.js';

/**
 * Security inventory of every HTTP route the api registers. A new route is covered
 * automatically: it must require a session (401), require the platform admin role when it
 * lives under /api/v1/admin (403), and refuse state changes without the CSRF header or
 * from another origin. Only the routes listed here may be public.
 */
const PUBLIC_ROUTES = new Set([
  'GET /health/live',
  'GET /health/ready',
  'GET /metrics',
  'GET /api/v1/auth/config',
  'POST /api/v1/auth/login',
  'GET /api/v1/auth/oidc/login',
  'GET /api/v1/auth/oidc/callback',
  'POST /api/v1/auth/oidc/backchannel-logout',
  'GET /api/v1/branding',
  'GET /api/v1/branding/assets/:kind',
]);
/** Server-to-server, authenticated by its own signed token: no browser, no CSRF header. */
const CSRF_EXEMPT = new Set(['POST /api/v1/auth/oidc/backchannel-logout']);
/** Signs the caller out; checked last so the session stays valid for the other checks. */
const SIGN_OUT = 'POST /api/v1/auth/logout';

/** Routes a read-only API token may call (docs/adr/0026): report reads, nothing else. */
const API_TOKEN_ROUTES =
  /^GET \/api\/v1\/(overview|trends|filter-options|clusters|findings|vulnerabilities|images|sbom|secrets|config-audit|settings\/vulnerabilities)(\/|$)/;

const PUBLIC_URL = 'http://portal.localhost:8080';
const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const PASSWORD = 'route-inventory-password-1';
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);
const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

interface Route {
  method: string;
  path: string;
  key: string;
}

interface Layer {
  route?: { path: unknown; methods: Record<string, boolean> };
}

function routesOf(testApp: TestApp): Route[] {
  const instance = testApp.app.getHttpAdapter().getInstance() as {
    router?: { stack: Layer[] };
    _router?: { stack: Layer[] };
  };
  const stack = (instance.router ?? instance._router)?.stack ?? [];
  const routes: Route[] = [];
  for (const layer of stack) {
    const template = layer.route?.path;
    if (typeof template !== 'string') continue;
    // Catch-all 404 handlers (wildcards, or every method of a path) are not endpoints.
    const methods = Object.keys(layer.route?.methods ?? {});
    if (template.includes('*') || methods.includes('_all') || methods.length > METHODS.size)
      continue;
    const path = template.length > 1 ? template.replace(/\/$/, '') : template;
    for (const [method, enabled] of Object.entries(layer.route?.methods ?? {})) {
      const upper = method.toUpperCase();
      const key = `${upper} ${path}`;
      if (!enabled || !METHODS.has(upper) || routes.some((route) => route.key === key)) continue;
      routes.push({ method: upper, path, key });
    }
  }
  return routes;
}

/** Concrete URL for a route template: ids are random UUIDs that match nothing. */
function urlFor(path: string): string {
  return path
    .replace(/:kind\b/g, 'logo-light')
    .replace(/:(id|[a-zA-Z]+Id)\b/g, '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f')
    .replace(/:[a-zA-Z]+/g, 'x');
}

function send(agent: ReturnType<typeof request.agent> | TestApp['server'], route: Route) {
  const target = typeof agent === 'function' || 'listen' in agent ? request(agent) : agent;
  const url = urlFor(route.path);
  switch (route.method) {
    case 'GET':
      return target.get(url);
    case 'POST':
      return target.post(url);
    case 'PUT':
      return target.put(url);
    case 'PATCH':
      return target.patch(url);
    case 'DELETE':
      return target.delete(url);
    default:
      throw new Error(`Unexpected method ${route.method}`);
  }
}

describe('route inventory: authentication, roles, and CSRF on every route', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let testApp: TestApp;
  let viewer: ReturnType<typeof request.agent>;
  let routes: Route[];

  beforeAll(async () => {
    database = await createTestDatabase();
    testApp = await createTestApp(database.url, {
      AUTH_MODE: 'session',
      PUBLIC_URL,
      SESSION_COOKIE_SECURE: 'false',
      API_DOCS_ENABLED: 'false',
    });
    await testApp.app.get(UsersService).createLocal(
      {
        username: 'viewer',
        displayName: 'Viewer',
        email: null,
        password: PASSWORD,
        mustChangePassword: false,
        isPlatformAdmin: false,
      },
      { principal: SYSTEM_ACTOR },
    );
    viewer = request.agent(testApp.server);
    await viewer
      .post('/api/v1/auth/login')
      .set(CSRF)
      .send({ username: 'viewer', password: PASSWORD })
      .expect(204);
    routes = routesOf(testApp);
  });

  afterAll(async () => {
    await testApp.app.close();
    await database.drop();
  });

  it('finds every route (sanity check of the inventory itself)', () => {
    const keys = routes.map((route) => route.key);
    expect(routes.length).toBeGreaterThan(50);
    for (const known of [
      'GET /api/v1/overview',
      'GET /api/v1/findings/export.csv',
      'POST /api/v1/admin/clusters',
      'PUT /api/v1/admin/branding/assets/:kind',
      'DELETE /api/v1/admin/groups/:id',
      'GET /api/v1/settings/vulnerabilities',
      'PUT /api/v1/admin/settings/vulnerabilities',
      'POST /api/v1/admin/suppressions',
      'PATCH /api/v1/admin/suppressions/:id',
      'DELETE /api/v1/admin/suppressions/:id',
      'POST /api/v1/admin/api-tokens',
      'DELETE /api/v1/admin/api-tokens/:id',
      ...PUBLIC_ROUTES,
    ]) {
      expect(keys).toContain(known);
    }
  });

  it('only the listed routes are public; everything else answers 401 without a session', async () => {
    const unexpected: string[] = [];
    for (const route of routes) {
      const res = await send(testApp.server, route).set(CSRF);
      const isPublic = res.status !== 401;
      if (isPublic !== PUBLIC_ROUTES.has(route.key)) {
        unexpected.push(`${route.key} -> ${res.status}`);
      }
    }
    expect(unexpected).toEqual([]);
  });

  it('every /api/v1/admin route answers 403 to a signed-in user who is not a platform admin', async () => {
    const admin = routes.filter((route) => route.path.startsWith('/api/v1/admin/'));
    expect(admin.length).toBeGreaterThan(20);
    const unexpected: string[] = [];
    for (const route of admin) {
      const res = await send(viewer, route).set(CSRF).set('Origin', PUBLIC_URL);
      if (res.status !== 403) unexpected.push(`${route.key} -> ${res.status}`);
    }
    expect(unexpected).toEqual([]);
    // Nothing reached a handler: no change was audited.
    const sql = await sqlClient(database.url);
    try {
      const { rows } = await sql.query<{ action: string }>(
        "SELECT action FROM audit_events WHERE action <> 'user.created' AND action NOT LIKE 'user.login%'",
      );
      expect(rows).toEqual([]);
    } finally {
      await sql.end();
    }
  });

  it('routes outside /api/v1/admin never require the admin role', async () => {
    const unexpected: string[] = [];
    for (const route of routes) {
      if (route.path.startsWith('/api/v1/admin/') || route.key === SIGN_OUT) continue;
      const res = await send(viewer, route).set(CSRF).set('Origin', PUBLIC_URL);
      if (res.status === 401 || res.status === 403) {
        unexpected.push(`${route.key} -> ${res.status}`);
      }
    }
    expect(unexpected).toEqual([]);
  });

  it('every state-changing route refuses a request without the CSRF header or from another origin', async () => {
    const unexpected: string[] = [];
    for (const route of routes) {
      if (SAFE.has(route.method) || CSRF_EXEMPT.has(route.key)) continue;
      const missing = await send(viewer, route).set('Origin', PUBLIC_URL);
      if (missing.status !== 403 || missing.body?.detail !== 'Missing CSRF header') {
        unexpected.push(`${route.key} without header -> ${missing.status}`);
      }
      const foreign = await send(viewer, route).set(CSRF).set('Origin', 'https://evil.example');
      if (foreign.status !== 403 || foreign.body?.detail !== 'Origin not allowed') {
        unexpected.push(`${route.key} from another origin -> ${foreign.status}`);
      }
      const crossSite = await send(viewer, route).set(CSRF).set('Sec-Fetch-Site', 'cross-site');
      if (crossSite.status !== 403) {
        unexpected.push(`${route.key} cross-site -> ${crossSite.status}`);
      }
    }
    expect(unexpected).toEqual([]);
    // The session survived all of the above.
    await viewer.get('/api/v1/auth/me').expect(200);
  });

  it('an API token reaches the report reads and no other route', async () => {
    const { token } = await testApp.app.get(ApiTokensService).create(
      {
        name: 'inventory',
        description: null,
        allClusters: true,
        groupIds: [],
        expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      },
      {
        principal: { ...SYSTEM_ACTOR, isPlatformAdmin: true, provider: 'local' },
        request: { header: () => undefined } as never,
      },
    );
    const unexpected: string[] = [];
    for (const route of routes) {
      if (PUBLIC_ROUTES.has(route.key)) continue;
      const res = await send(testApp.server, route)
        .set(CSRF)
        .set('Authorization', `Bearer ${token}`);
      const refused = res.status === 403 || res.status === 401;
      if (refused === API_TOKEN_ROUTES.test(route.key)) {
        unexpected.push(`${route.key} -> ${res.status}`);
      }
    }
    expect(unexpected).toEqual([]);
  });

  it('error responses never expose stack traces or internals', async () => {
    for (const route of routes) {
      const res = await send(viewer, route).set(CSRF).set('Origin', PUBLIC_URL).send('{"broken"');
      const text = JSON.stringify(res.body ?? {}) + res.text;
      expect(text, route.key).not.toMatch(/\bat .+\.(js|ts):\d+/);
      expect(text, route.key).not.toMatch(/prisma|PrismaClient|SELECT |node_modules/i);
    }
  });
});
