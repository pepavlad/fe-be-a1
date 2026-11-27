import { NestFastifyApplication } from '@nestjs/platform-fastify';
import { DataSource } from 'typeorm';

import { PolicyStateService } from '@/modules/rbac/policy-state.service';
import { PolicyService } from '@/modules/rbac/policy.service';
import { RbacBootstrapService } from '@/modules/rbac/rbac-bootstrap.service';
import { AccessDeniedError } from '@/modules/rbac/rbac.errors';
import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';

import {
  captureLogs,
  createE2eApp,
  jsonPost,
  truncateAll,
} from '../utils/e2e-app';
import {
  bootstrapWithAdmin,
  createSession,
  grantRole,
  insertGrant,
  insertPermission,
  insertRole,
  probeCalls,
  ProbeModule,
  resetRbac,
  roleIdByName,
} from '../utils/rbac.fixture';

const version = async (ds: DataSource): Promise<number> =>
  (
    await ds.query<{ version: number }[]>(
      'SELECT version FROM rbac_policy_state',
    )
  )[0].version;

const rolesOf = async (ds: DataSource, userId: string): Promise<string[]> =>
  (
    await ds.query<{ name: string }[]>(
      `SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = $1 ORDER BY r.name`,
      [userId],
    )
  ).map((r) => r.name);

describe('RBAC schema (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;

  beforeAll(async () => {
    ({ app, dataSource } = await createE2eApp({
      mailer: { send: () => Promise.resolve() },
    }));
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    await truncateAll(dataSource);
    await resetRbac(dataSource);
  });

  it('policy state starts as a single row', async () => {
    const rows = await dataSource.query<{ id: number; version: number }[]>(
      'SELECT id, version FROM rbac_policy_state',
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].id).toBe(1);

    await expect(
      dataSource.query(
        'INSERT INTO rbac_policy_state (id, version) VALUES (2, 0)',
      ),
    ).rejects.toMatchObject({ code: '23514' });
  });

  it('a duplicate role name is rejected by the database', async () => {
    await insertRole(dataSource, 'editor');
    await expect(insertRole(dataSource, 'editor')).rejects.toMatchObject({
      code: '23505',
    });
  });

  // ON DELETE RESTRICT raises restrict_violation (23001); only NO ACTION raises 23503.
  it('deleting a role in use is restricted', async () => {
    const { userId } = await createSession(app, 'rbac-user@example.com');
    const roleId = await insertRole(dataSource, 'editor');
    await dataSource.query(
      'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)',
      [userId, roleId],
    );
    await expect(
      dataSource.query('DELETE FROM roles WHERE id = $1', [roleId]),
    ).rejects.toMatchObject({ code: '23001' });
  });
});

describe('RBAC bootstrap (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let logs: string[];

  beforeAll(async () => {
    ({ app, dataSource } = await createE2eApp({
      mailer: { send: () => Promise.resolve() },
    }));
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    logs = [];
    captureLogs(logs);
    await truncateAll(dataSource);
    await resetRbac(dataSource);
  });

  afterEach(() => jest.restoreAllMocks());

  it('bootstrap creates the catalog', async () => {
    const before = await version(dataSource);

    await bootstrapWithAdmin(app, dataSource);

    const permissions = await dataSource.query<
      { name: string; description: string | null; actions: string[] }[]
    >(
      `SELECT p.name, p.description,
              ARRAY(SELECT pa.name FROM permission_actions pa
                     WHERE pa.permission_id = p.id ORDER BY pa.name)::text[] AS actions
         FROM permissions p ORDER BY p.name`,
    );
    expect(permissions).toEqual([
      { name: 'rbac', description: null, actions: ['manage'] },
      {
        name: 'users',
        description: null,
        actions: [
          'delete',
          'delete_any',
          'list',
          'read',
          'read_any',
          'update',
          'update_any',
        ],
      },
    ]);

    const grants = await dataSource.query<
      {
        role: string;
        permission: string;
        allActions: boolean;
        actions: string[];
      }[]
    >(
      `SELECT r.name AS role, p.name AS permission, g.all_actions AS "allActions",
              ARRAY(SELECT ga.action FROM role_grant_actions ga
                     WHERE ga.grant_id = g.id ORDER BY ga.action)::text[] AS actions
         FROM role_grants g
         JOIN roles r ON r.id = g.role_id
         JOIN permissions p ON p.id = g.permission_id
        ORDER BY r.name, p.name`,
    );
    expect(grants).toEqual([
      { role: 'admin', permission: 'rbac', allActions: true, actions: [] },
      { role: 'admin', permission: 'users', allActions: true, actions: [] },
      {
        role: 'user',
        permission: 'users',
        allActions: false,
        actions: ['delete', 'read', 'update'],
      },
    ]);
    const roles = await dataSource.query<{ name: string }[]>(
      'SELECT name FROM roles ORDER BY name',
    );
    expect(roles.map((r) => r.name)).toEqual(['admin', 'user']);

    expect(await version(dataSource)).toBe(before + 1);
    expect(logs.some((l) => l.includes('"operation":"bootstrap"'))).toBe(true);
  });

  it('admin gets admin only; active users without roles get user; pending users get nothing', async () => {
    const active = await createSession(app, 'active@example.com');
    const pending = await app.get(UsersService).create({
      email: 'pending@example.com',
      passwordHash: '$2b$12$not-a-real-hash-not-a-real-hash-not-a-real-has',
      status: UserStatus.Pending,
      activatedAt: null,
    });

    const admin = await bootstrapWithAdmin(app, dataSource);

    expect(await rolesOf(dataSource, admin.userId)).toEqual(['admin']);
    expect(await rolesOf(dataSource, active.userId)).toEqual(['user']);
    expect(await rolesOf(dataSource, pending.id)).toEqual([]);
  });

  it('second run changes nothing', async () => {
    const other = await createSession(app, 'other@example.com');
    const admin = await bootstrapWithAdmin(app, dataSource);
    await dataSource.query(
      'DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2',
      [other.userId, await roleIdByName(dataSource, 'user')],
    );
    await dataSource.query(
      'UPDATE rbac_policy_state SET version = version + 1',
    );
    const before = await version(dataSource);

    await expect(app.get(RbacBootstrapService).run(admin.userId)).resolves.toBe(
      'skipped',
    );

    expect(await rolesOf(dataSource, other.userId)).toEqual([]);
    expect(await version(dataSource)).toBe(before);
  });

  it('an unknown admin id fails and leaves the policy empty', async () => {
    const before = await version(dataSource);

    await expect(
      app.get(RbacBootstrapService).run('00000000-0000-4000-8000-000000000000'),
    ).rejects.toThrow(
      'RBAC_BOOTSTRAP_ADMIN_USER_ID does not name an existing user',
    );

    const roles = await dataSource.query<unknown[]>('SELECT 1 FROM roles');
    expect(roles).toHaveLength(0);
    expect(await version(dataSource)).toBe(before);
  });

  it('seeded user role reaches its own profile actions only', async () => {
    const member = await createSession(app, 'member@example.com');
    const admin = await bootstrapWithAdmin(app, dataSource);
    const policy = app.get(PolicyService);

    for (const action of ['read', 'update', 'delete']) {
      await expect(
        policy.authorize(member.userId, 'users', action),
      ).resolves.toBeUndefined();
    }
    for (const action of ['read_any', 'list']) {
      await expect(
        policy.authorize(member.userId, 'users', action),
      ).rejects.toBeInstanceOf(AccessDeniedError);
    }
    await expect(
      policy.authorize(admin.userId, 'users', 'list'),
    ).resolves.toBeUndefined();
    await expect(
      policy.authorize(admin.userId, 'rbac', 'manage'),
    ).resolves.toBeUndefined();
  });
});

describe('RBAC access guard (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let logs: string[];
  let admin: { userId: string; cookie: string };

  const read = (id: string, cookie?: string) =>
    app.inject({
      method: 'GET',
      url: `/probe/docs/${id}`,
      headers: cookie === undefined ? {} : { cookie },
    });
  const write = (cookie: string) =>
    jsonPost(app)('/probe/docs', {}, { cookie });

  /** A fresh user holding the given roles (each with a grant on `docs`). */
  async function userWith(
    email: string,
    grants: { role: string; actions?: string[] }[],
  ): Promise<{ userId: string; cookie: string }> {
    const session = await createSession(app, email);
    for (const g of grants) {
      await insertRole(dataSource, g.role);
      await insertGrant(dataSource, {
        role: g.role,
        permission: 'docs',
        actions: g.actions,
      });
      await grantRole(dataSource, session.userId, g.role);
    }
    return session;
  }

  beforeAll(async () => {
    ({ app, dataSource } = await createE2eApp({
      mailer: { send: () => Promise.resolve() },
      extraImports: [ProbeModule],
    }));
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    logs = [];
    captureLogs(logs);
    probeCalls.count = 0;
    await truncateAll(dataSource);
    await resetRbac(dataSource);
    admin = await bootstrapWithAdmin(app, dataSource);
    await insertPermission(dataSource, 'docs', ['read', 'write']);
  });

  afterEach(() => jest.restoreAllMocks());

  it('no cookie → 401 and the handler is not called', async () => {
    const res = await read('known');

    expect(res.statusCode).toBe(401);
    expect(probeCalls.count).toBe(0);
  });

  it("user without a docs grant → 403 { code: 'forbidden' }, handler not called", async () => {
    const { cookie } = await createSession(app, 'nogrant@example.com');

    const res = await read('known', cookie);

    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({
      statusCode: 403,
      code: 'forbidden',
      message: 'Forbidden',
    });
    expect(probeCalls.count).toBe(0);
    expect(
      logs.some(
        (l) =>
          l.includes('"event":"rbac.access_denied"') &&
          l.includes('"operation":"ProbeController.read"'),
      ),
    ).toBe(true);
    expect(logs.join('\n')).not.toContain(cookie.split('=')[1]);
  });

  it('union of roles: one role read, another write → both allowed', async () => {
    const { cookie } = await userWith('union@example.com', [
      { role: 'reader', actions: ['read'] },
      { role: 'writer', actions: ['write'] },
    ]);

    expect((await read('known', cookie)).statusCode).toBe(200);
    expect((await write(cookie)).statusCode).toBe(201);
  });

  it('all-actions grant allows read and write; explicit [read] denies write', async () => {
    const editor = await userWith('editor@example.com', [{ role: 'editor' }]);
    const viewer = await userWith('viewer@example.com', [
      { role: 'viewer', actions: ['read'] },
    ]);

    expect((await read('known', editor.cookie)).statusCode).toBe(200);
    expect((await write(editor.cookie)).statusCode).toBe(201);
    expect((await read('known', viewer.cookie)).statusCode).toBe(200);
    expect((await write(viewer.cookie)).statusCode).toBe(403);
  });

  it('403 before 404', async () => {
    const { userId, cookie } = await createSession(app, 'probe@example.com');

    const denied = await read('missing', cookie);
    expect(denied.statusCode).toBe(403);
    expect(denied.json()).toMatchObject({ code: 'forbidden' });

    await insertRole(dataSource, 'reader');
    await insertGrant(dataSource, {
      role: 'reader',
      permission: 'docs',
      actions: ['read'],
    });
    await grantRole(dataSource, userId, 'reader');
    expect((await read('missing', cookie)).statusCode).toBe(404);
  });

  it('next request sees a new grant without re-login', async () => {
    const { userId, cookie } = await createSession(app, 'later@example.com');
    await insertRole(dataSource, 'reader');
    await grantRole(dataSource, userId, 'reader');
    expect((await read('known', cookie)).statusCode).toBe(403);

    await insertGrant(dataSource, {
      role: 'reader',
      permission: 'docs',
      actions: ['read'],
    });

    expect((await read('known', cookie)).statusCode).toBe(200);
  });

  it('unmarked route is forbidden', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/probe/unmarked',
      headers: { cookie: admin.cookie },
    });

    expect(res.statusCode).toBe(403);
    expect(res.json()).toMatchObject({ code: 'forbidden' });
    expect(logs.some((l) => l.includes('ProbeController.unmarked'))).toBe(true);
  });

  it('public routes still work', async () => {
    const post = jsonPost(app);

    const reg = await post('/registration', {
      email: 'public@example.com',
      password: 'abcdefg1',
    });
    expect(reg.statusCode).toBe(201);
    const login = await post('/auth/login', {
      email: 'public@example.com',
      password: 'abcdefg1',
    });
    expect(login.statusCode).toBe(204);
    const health = await app.inject({ method: 'GET', url: '/health' });
    expect(health.statusCode).toBe(200);
  });

  it('stale snapshot that cannot be reloaded → 503, then recovers', async () => {
    const { cookie } = await userWith('stale@example.com', [
      { role: 'reader', actions: ['read'] },
    ]);
    expect((await read('known', cookie)).statusCode).toBe(200);
    probeCalls.count = 0;

    jest
      .spyOn(PolicyStateService.prototype, 'loadRows')
      .mockRejectedValueOnce(new Error('db'));
    await dataSource.query(
      'UPDATE rbac_policy_state SET version = version + 1',
    );

    const failed = await read('known', cookie);
    expect(failed.statusCode).toBe(503);
    expect(failed.json()).toMatchObject({ code: 'policy_unavailable' });
    expect(probeCalls.count).toBe(0);

    expect((await read('known', cookie)).statusCode).toBe(200);
  });

  it('empty policy (no bootstrap) denies', async () => {
    const { cookie } = await userWith('empty@example.com', [
      { role: 'reader', actions: ['read'] },
    ]);
    expect((await read('known', cookie)).statusCode).toBe(200);
    probeCalls.count = 0;

    await resetRbac(dataSource);

    expect((await read('known', cookie)).statusCode).toBe(403);
    expect(probeCalls.count).toBe(0);
  });
});

describe('RBAC roles API (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let logs: string[];
  let admin: { userId: string; cookie: string };

  const BASE = '/admin/rbac/roles';
  const UNKNOWN = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';

  const send = (
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    url: string,
    cookie: string,
    payload?: unknown,
  ) =>
    app.inject({
      method,
      url,
      headers:
        payload === undefined
          ? { cookie }
          : { cookie, 'content-type': 'application/json' },
      payload: payload === undefined ? undefined : JSON.stringify(payload),
    });

  beforeAll(async () => {
    ({ app, dataSource } = await createE2eApp({
      mailer: { send: () => Promise.resolve() },
    }));
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    logs = [];
    captureLogs(logs);
    await truncateAll(dataSource);
    await resetRbac(dataSource);
    admin = await bootstrapWithAdmin(app, dataSource);
  });

  afterEach(() => jest.restoreAllMocks());

  it('CRUD round trip', async () => {
    const v0 = await version(dataSource);

    const created = await send('POST', BASE, admin.cookie, {
      name: ' Editor ',
      description: ' Edits things ',
    });
    expect(created.statusCode).toBe(201);
    const role = created.json<Record<string, string | null>>();
    expect(Object.keys(role).sort()).toEqual([
      'createdAt',
      'description',
      'id',
      'name',
      'updatedAt',
    ]);
    expect(role).toMatchObject({ name: 'editor', description: 'Edits things' });
    expect(await version(dataSource)).toBe(v0 + 1);

    const list = await send('GET', BASE, admin.cookie);
    expect(list.statusCode).toBe(200);
    const names = list.json<{ name: string }[]>().map((r) => r.name);
    expect(names).toEqual(expect.arrayContaining(['admin', 'user', 'editor']));
    expect(await version(dataSource)).toBe(v0 + 1);

    const replaced = await send('PUT', `${BASE}/${role.id}`, admin.cookie, {
      name: 'writer',
      description: '',
    });
    expect(replaced.statusCode).toBe(200);
    const after = replaced.json<Record<string, string | null>>();
    expect(after).toMatchObject({
      id: role.id,
      name: 'writer',
      description: null,
      createdAt: role.createdAt,
    });
    expect(new Date(after.updatedAt!).getTime()).toBeGreaterThan(
      new Date(role.updatedAt!).getTime(),
    );
    expect(await version(dataSource)).toBe(v0 + 2);

    const deleted = await send('DELETE', `${BASE}/${role.id}`, admin.cookie);
    expect(deleted.statusCode).toBe(204);
    expect(deleted.body).toBe('');
    expect(await version(dataSource)).toBe(v0 + 3);
    await expect(roleIdByName(dataSource, 'writer')).rejects.toThrow();

    const changes = logs.filter(
      (l) =>
        l.includes('"event":"rbac.admin_change"') &&
        l.includes(`"actorUserId":"${admin.userId}"`),
    );
    expect(changes.map((l) => /"operation":"([^"]+)"/.exec(l)?.[1])).toEqual([
      'role.create',
      'role.replace',
      'role.delete',
    ]);
  });

  it("' Editor ' after 'editor' → 409 name_taken; version unchanged", async () => {
    expect(
      (await send('POST', BASE, admin.cookie, { name: 'editor' })).statusCode,
    ).toBe(201);
    const v = await version(dataSource);

    const dup = await send('POST', BASE, admin.cookie, { name: ' Editor ' });
    expect(dup.statusCode).toBe(409);
    expect(dup.json()).toMatchObject({ code: 'name_taken' });
    expect(await version(dataSource)).toBe(v);

    const userId = await roleIdByName(dataSource, 'user');
    const rename = await send('PUT', `${BASE}/${userId}`, admin.cookie, {
      name: 'EDITOR',
    });
    expect(rename.statusCode).toBe(409);
    expect(rename.json()).toMatchObject({ code: 'name_taken' });
    expect(await version(dataSource)).toBe(v);
    expect(
      logs.some(
        (l) =>
          l.includes('"event":"rbac.admin_rejected"') &&
          l.includes('"operation":"RolesController.create"') &&
          l.includes('"status":409'),
      ),
    ).toBe(true);
  });

  it('delete of the user role while assigned → 409 in_use', async () => {
    const plain = await createSession(app, 'plain@example.com');
    await grantRole(dataSource, plain.userId, 'user');
    const v = await version(dataSource);

    const res = await send(
      'DELETE',
      `${BASE}/${await roleIdByName(dataSource, 'user')}`,
      admin.cookie,
    );
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'in_use' });
    expect(await version(dataSource)).toBe(v);
  });

  it('delete of a role assigned to a user but without grants → 409 in_use', async () => {
    const plain = await createSession(app, 'plain@example.com');
    const id = await insertRole(dataSource, 'member');
    await grantRole(dataSource, plain.userId, 'member');

    const res = await send('DELETE', `${BASE}/${id}`, admin.cookie);
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'in_use' });
  });

  it('unknown id → 404; bad uuid → 400', async () => {
    const v = await version(dataSource);
    for (const res of [
      await send('PUT', `${BASE}/${UNKNOWN}`, admin.cookie, { name: 'x' }),
      await send('DELETE', `${BASE}/${UNKNOWN}`, admin.cookie),
    ]) {
      expect(res.statusCode).toBe(404);
      expect(res.json()).toMatchObject({ code: 'not_found' });
    }
    expect(
      (await send('PUT', `${BASE}/not-a-uuid`, admin.cookie, { name: 'x' }))
        .statusCode,
    ).toBe(400);
    expect(
      (await send('DELETE', `${BASE}/not-a-uuid`, admin.cookie)).statusCode,
    ).toBe(400);
    expect(
      (await send('POST', BASE, admin.cookie, { name: '1abc' })).statusCode,
    ).toBe(400);
    expect(await version(dataSource)).toBe(v);
  });

  it('non-admin gets 403 before validation and lookup', async () => {
    const plain = await createSession(app, 'plain@example.com');

    const bad = await send('PUT', `${BASE}/not-a-uuid`, plain.cookie, {});
    expect(bad.statusCode).toBe(403);
    expect(bad.json()).toMatchObject({ code: 'forbidden' });
    const unknown = await send('PUT', `${BASE}/${UNKNOWN}`, plain.cookie, {});
    expect(unknown.statusCode).toBe(403);

    expect(
      logs.filter(
        (l) =>
          l.includes('"event":"rbac.admin_rejected"') &&
          l.includes(`"actorUserId":"${plain.userId}"`) &&
          l.includes('"operation":"RolesController.replace"') &&
          l.includes('"status":403'),
      ),
    ).toHaveLength(2);
  });

  it('no session → 401, not audited as an admin rejection', async () => {
    const res = await app.inject({ method: 'GET', url: BASE });
    expect(res.statusCode).toBe(401);
    expect(logs.some((l) => l.includes('rbac.admin_rejected'))).toBe(false);
  });

  it('logs never contain the description', async () => {
    const created = await send('POST', BASE, admin.cookie, {
      name: 'editor',
      description: 'secret-desc',
    });
    expect(created.statusCode).toBe(201);
    await send('POST', BASE, admin.cookie, {
      name: 'editor',
      description: 'secret-desc',
    });
    await send('POST', BASE, admin.cookie, {
      name: '1bad',
      description: 'secret-desc',
    });

    expect(logs.length).toBeGreaterThan(0);
    expect(logs.join('\n')).not.toContain('secret-desc');
    expect(logs.join('\n')).not.toContain(admin.cookie.split('=')[1]);
  });
});
