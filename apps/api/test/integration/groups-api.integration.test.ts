import request from 'supertest';
import type pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  auditEventListSchema,
  clusterDashboardSchema,
  findingListSchema,
  grantSchema,
  groupDetailSchema,
  groupListSchema,
  groupSchema,
  overviewSchema,
  userAccessSchema,
  userSchema,
} from '@vulnfleet/shared';
import { SYSTEM_ACTOR } from '../../src/auth/principal.js';
import { UsersService } from '../../src/users/users.service.js';
import { createTestCollector, type TestCollector } from '../helpers/collector.js';
import { createTestApp, type TestApp } from '../helpers/create-app.js';
import { countEverySeverity, createTestDatabase, sqlClient } from '../helpers/database.js';
import { FakeKubeApi } from '../helpers/fake-kube-api.js';
import { FAKE_TOKEN, loadReport, NAMESPACED_FIXTURES } from '../helpers/fixtures.js';

const CSRF = { 'X-Vulnfleet-CSRF': '1' };
const PASSWORD = 'group-test-password-1';

/**
 * Real sessions and real grants (no development headers). Data as in the dashboard test:
 * alpha has payments (6 findings), shop (3), legacy (2) and one cluster-scoped finding;
 * bravo has payments (4) and one cluster-scoped finding.
 */
describe('groups, members, grants, and the access they give', () => {
  let database: Awaited<ReturnType<typeof createTestDatabase>>;
  let collector: TestCollector;
  let testApp: TestApp;
  let sql: pg.Client;
  const kube = new FakeKubeApi(FAKE_TOKEN);
  let alpha: string;
  let bravo: string;
  let admin: ReturnType<typeof request.agent>;
  let viewer: ReturnType<typeof request.agent>;
  let viewerId: string;

  const signIn = async (username: string) => {
    const agent = request.agent(testApp.server);
    await agent
      .post('/api/v1/auth/login')
      .set(CSRF)
      .send({ username, password: PASSWORD })
      .expect(204);
    return agent;
  };
  const createGroup = async (name: string) =>
    groupSchema.parse(
      (await admin.post('/api/v1/admin/groups').set(CSRF).send({ name }).expect(201)).body,
    );
  const grant = (groupId: string, clusterId: string, namespace: string | null = null) =>
    admin.post(`/api/v1/admin/groups/${groupId}/grants`).set(CSRF).send({ clusterId, namespace });
  const addMember = (groupId: string, userId: string) =>
    admin.put(`/api/v1/admin/groups/${groupId}/members/${userId}`).set(CSRF);
  const overview = async () =>
    overviewSchema.parse((await viewer.get('/api/v1/overview').expect(200)).body);

  beforeAll(async () => {
    database = await createTestDatabase();
    await countEverySeverity(database.url);
    await kube.start();
    collector = await createTestCollector(database.url);
    alpha = await collector.addCluster({ name: 'alpha', apiUrl: kube.url, token: FAKE_TOKEN });
    bravo = await collector.addCluster({ name: 'bravo', apiUrl: kube.url, token: FAKE_TOKEN });
    kube.items.vulnerabilityreports = NAMESPACED_FIXTURES.map(loadReport);
    kube.items.clustervulnerabilityreports = [loadReport('cluster-node')];
    expect(await collector.sync.sync(alpha, 'manual')).toMatchObject({ status: 'SUCCESS' });
    kube.items.vulnerabilityreports = [loadReport('payments-api')];
    expect(await collector.sync.sync(bravo, 'manual')).toMatchObject({ status: 'SUCCESS' });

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
    viewerId = (
      await users.createLocal(
        { ...base, username: 'viewer', displayName: 'Viewer', isPlatformAdmin: false },
        { principal: SYSTEM_ACTOR },
      )
    ).id;
    admin = await signIn('admin');
    viewer = await signIn('viewer');
  });

  afterAll(async () => {
    await sql.end();
    await testApp.app.close();
    await collector.close();
    await kube.stop();
    await database.drop();
  });

  beforeEach(async () => {
    await sql.query('DELETE FROM groups; DELETE FROM audit_events;');
  });

  it('a user without groups sees nothing', async () => {
    const body = await overview();
    expect(body.clusters).toEqual([]);
    expect(body.totals.occurrences).toBe(0);
    await viewer.get(`/api/v1/clusters/${alpha}`).expect(404);
  });

  it('a namespace grant shows only that namespace, never cluster-scoped reports', async () => {
    const team = await createGroup('payments-team');
    grantSchema.parse((await grant(team.id, alpha, 'payments').expect(201)).body);
    await addMember(team.id, viewerId).expect(204);

    const body = await overview();
    expect(body.clusters.map((c) => c.name)).toEqual(['alpha']);
    expect(body.totals.occurrences).toBe(6);
    const cluster = clusterDashboardSchema.parse(
      (await viewer.get(`/api/v1/clusters/${alpha}`).expect(200)).body,
    );
    expect(cluster.namespaces.map((n) => n.namespace)).toEqual(['payments']);
    await viewer.get(`/api/v1/clusters/${bravo}`).expect(404);
    const csv = await viewer.get('/api/v1/findings/export.csv').expect(200);
    expect(csv.text.trim().split('\r\n')).toHaveLength(1 + 6);
  });

  it('access is the union of every group, and changes apply at the next request', async () => {
    const payments = await createGroup('payments-team');
    const ops = await createGroup('bravo-ops');
    await grant(payments.id, alpha, 'payments').expect(201);
    await grant(ops.id, bravo).expect(201); // whole cluster, cluster-scoped report included
    await addMember(payments.id, viewerId).expect(204);
    await addMember(ops.id, viewerId).expect(204);
    await addMember(ops.id, viewerId).expect(204); // idempotent

    expect((await overview()).totals.occurrences).toBe(6 + 5);
    const findings = findingListSchema.parse(
      (await viewer.get(`/api/v1/findings?clusterId=${bravo}&namespace=`).expect(200)).body,
    );
    expect(findings.total).toBe(1);

    const access = userAccessSchema.parse(
      (await admin.get(`/api/v1/admin/users/${viewerId}/access`).expect(200)).body,
    );
    expect(access.groups.map((g) => g.name)).toEqual(['bravo-ops', 'payments-team']);
    expect(access.grants.map((g) => `${g.clusterName}/${g.namespace ?? '*'}`).sort()).toEqual([
      'alpha/payments',
      'bravo/*',
    ]);

    await admin.delete(`/api/v1/admin/groups/${ops.id}/members/${viewerId}`).set(CSRF).expect(204);
    expect((await overview()).totals.occurrences).toBe(6);
    await admin.delete(`/api/v1/admin/groups/${payments.id}`).set(CSRF).expect(204);
    expect((await overview()).totals.occurrences).toBe(0);
  });

  it('removing a grant removes the access', async () => {
    const team = await createGroup('alpha-all');
    const created = grantSchema.parse((await grant(team.id, alpha).expect(201)).body);
    expect(created).toMatchObject({ clusterName: 'alpha', namespace: null });
    await addMember(team.id, viewerId).expect(204);
    expect((await overview()).totals.occurrences).toBe(12);
    await admin
      .delete(`/api/v1/admin/groups/${team.id}/grants/${created.id}`)
      .set(CSRF)
      .expect(204);
    expect((await overview()).totals.occurrences).toBe(0);
  });

  it('validates grants and group names', async () => {
    const team = await createGroup('Team');
    await admin.post('/api/v1/admin/groups').set(CSRF).send({ name: 'team' }).expect(409);
    await grant(team.id, alpha, '').expect(400); // '' is how cluster-scoped reports are stored
    await grant(team.id, alpha, 'Payments').expect(400);
    await grant(team.id, alpha, 'payments').expect(201);
    await grant(team.id, alpha, 'payments').expect(409);
    await grant(team.id, alpha).expect(201);
    await grant(team.id, alpha).expect(409); // NULLS NOT DISTINCT
    await grant(team.id, '00000000-0000-4000-8000-000000000000').expect(400);
    await admin.get('/api/v1/admin/groups/00000000-0000-4000-8000-000000000000').expect(404);
    await addMember(team.id, '00000000-0000-4000-8000-000000000000').expect(404);
    await admin.delete(`/api/v1/admin/groups/${team.id}/members/${viewerId}`).set(CSRF).expect(404);
  });

  it('shows a group with its members and grants, and lists groups with counts', async () => {
    const team = await createGroup('payments-team');
    await grant(team.id, alpha, 'payments').expect(201);
    await grant(team.id, bravo).expect(201);
    await addMember(team.id, viewerId).expect(204);
    const detail = groupDetailSchema.parse(
      (await admin.get(`/api/v1/admin/groups/${team.id}`).expect(200)).body,
    );
    expect(detail.members.map((m) => m.username)).toEqual(['viewer']);
    expect(detail.grants.map((g) => `${g.clusterName}/${g.namespace ?? '*'}`)).toEqual([
      'alpha/payments',
      'bravo/*',
    ]);
    const list = groupListSchema.parse((await admin.get('/api/v1/admin/groups').expect(200)).body);
    expect(list.items[0]).toMatchObject({ name: 'payments-team', memberCount: 1, grantCount: 2 });

    const renamed = groupSchema.parse(
      (
        await admin
          .patch(`/api/v1/admin/groups/${team.id}`)
          .set(CSRF)
          .send({ name: 'payments', description: 'Payments squad' })
          .expect(200)
      ).body,
    );
    expect(renamed).toMatchObject({ name: 'payments', description: 'Payments squad' });
  });

  it('is for platform admins only', async () => {
    await viewer.get('/api/v1/admin/groups').expect(403);
    await viewer.post('/api/v1/admin/groups').set(CSRF).send({ name: 'x' }).expect(403);
    await viewer.get(`/api/v1/admin/users/${viewerId}/access`).expect(403);
    await viewer.get('/api/v1/admin/audit-events').expect(403);
  });

  it('audits every change and lists audit events newest first, with filters', async () => {
    const team = await createGroup('auditors');
    const created = grantSchema.parse((await grant(team.id, alpha, 'shop').expect(201)).body);
    await addMember(team.id, viewerId).expect(204);
    await admin.delete(`/api/v1/admin/groups/${team.id}/members/${viewerId}`).set(CSRF).expect(204);
    await admin
      .delete(`/api/v1/admin/groups/${team.id}/grants/${created.id}`)
      .set(CSRF)
      .expect(204);
    await admin.delete(`/api/v1/admin/groups/${team.id}`).set(CSRF).expect(204);

    const all = auditEventListSchema.parse(
      (await admin.get('/api/v1/admin/audit-events?action=group.').expect(200)).body,
    );
    expect(all.items.map((e) => e.action)).toEqual([
      'group.deleted',
      'group.member_removed',
      'group.member_added',
      'group.created',
    ]);
    expect(all.items.every((e) => e.actorLabel === 'admin' && e.targetId === team.id)).toBe(true);
    const grants = auditEventListSchema.parse(
      (await admin.get('/api/v1/admin/audit-events?action=grant.').expect(200)).body,
    );
    expect(grants.items.map((e) => [e.action, e.details?.['namespace']])).toEqual([
      ['grant.deleted', 'shop'],
      ['grant.created', 'shop'],
    ]);
    const byActor = auditEventListSchema.parse(
      (await admin.get('/api/v1/admin/audit-events?actor=nobody').expect(200)).body,
    );
    expect(byActor.total).toBe(0);
    await admin.get('/api/v1/admin/audit-events?action=DROP%20TABLE').expect(400);
  });

  it('deleting a cluster deletes its grants but keeps the audit trail', async () => {
    const extra = await collector.addCluster({
      name: 'charlie',
      apiUrl: kube.url,
      token: FAKE_TOKEN,
    });
    const team = await createGroup('charlie-team');
    await grant(team.id, extra).expect(201);
    await admin.delete(`/api/v1/admin/clusters/${extra}`).set(CSRF).expect(204);
    const detail = groupDetailSchema.parse(
      (await admin.get(`/api/v1/admin/groups/${team.id}`).expect(200)).body,
    );
    expect(detail.grants).toEqual([]);
    const audit = auditEventListSchema.parse(
      (await admin.get('/api/v1/admin/audit-events?action=grant.created').expect(200)).body,
    );
    expect(audit.total).toBe(1);
  });

  it('a disabled user keeps no access even with grants', async () => {
    const team = await createGroup('everyone');
    await grant(team.id, alpha).expect(201);
    await addMember(team.id, viewerId).expect(204);
    userSchema.parse(
      (
        await admin
          .patch(`/api/v1/admin/users/${viewerId}`)
          .set(CSRF)
          .send({ disabled: true })
          .expect(200)
      ).body,
    );
    await viewer.get('/api/v1/overview').expect(401);
    await admin
      .patch(`/api/v1/admin/users/${viewerId}`)
      .set(CSRF)
      .send({ disabled: false })
      .expect(200);
    viewer = await signIn('viewer');
  });
});
