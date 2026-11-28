import { NestFastifyApplication } from '@nestjs/platform-fastify';
import { DataSource } from 'typeorm';

import { ConfigService } from '@/core/config/config.service';
import { PolicyStateService } from '@/modules/rbac/policy-state.service';
import { PolicyService } from '@/modules/rbac/policy.service';
import { RbacBootstrapService } from '@/modules/rbac/rbac-bootstrap.service';
import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';

import {
  captureLogs,
  createE2eApp,
  installConfigOverrides,
  jsonPost,
  truncateAll,
} from '../utils/e2e-app';
import { otpFrom } from '../utils/mail';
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

type Method = 'GET' | 'POST' | 'PUT' | 'DELETE';

/** Request with the session cookie; a JSON body when `payload` is given. */
const adminRequest = (
  app: NestFastifyApplication,
  method: Method,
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
      expect(
        (await policy.decide(member.userId, 'users', action)).allowed,
      ).toBe(true);
    }
    for (const action of ['read_any', 'list']) {
      expect(
        (await policy.decide(member.userId, 'users', action)).allowed,
      ).toBe(false);
    }
    expect((await policy.decide(admin.userId, 'users', 'list')).allowed).toBe(
      true,
    );
    expect((await policy.decide(admin.userId, 'rbac', 'manage')).allowed).toBe(
      true,
    );
  });
});

describe('RBAC access guard (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let logs: string[];
  let startupLogs: string[];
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
    startupLogs = [];
    captureLogs(startupLogs);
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

  it("user without a docs grant → 403 { code: 'permission_denied' }, handler not called", async () => {
    const { cookie } = await createSession(app, 'nogrant@example.com');

    const res = await read('known', cookie);

    expect(res.statusCode).toBe(403);
    expect(res.json()).toEqual({
      statusCode: 403,
      code: 'permission_denied',
      message: 'Forbidden',
    });
    expect(probeCalls.count).toBe(0);
    expect(
      logs.some(
        (l) =>
          l.includes('"event":"access.denied"') &&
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
    expect(denied.json()).toMatchObject({ code: 'permission_denied' });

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

  it('unmarked route is 503 authorization_unavailable, handler not called', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/probe/unmarked',
      headers: { cookie: admin.cookie },
    });

    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual({
      statusCode: 503,
      code: 'authorization_unavailable',
      message: 'Authorization temporarily unavailable',
    });
    expect(
      logs.some(
        (l) =>
          l.includes('"event":"access.unavailable"') &&
          l.includes('"dependency":"route_configuration"') &&
          l.includes('ProbeController.unmarked'),
      ),
    ).toBe(true);
    expect(
      startupLogs.some(
        (l) =>
          l.includes('"event":"access.route_invalid"') &&
          l.includes('"operation":"ProbeController.unmarked"') &&
          l.includes('"reason":"missing"'),
      ),
    ).toBe(true);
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
    expect(failed.json()).toMatchObject({ code: 'authorization_unavailable' });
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
    method: Method,
    url: string,
    cookie: string,
    payload?: unknown,
  ) => adminRequest(app, method, url, cookie, payload);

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
    // Registration after the bootstrap assigns `user`.
    const plain = await createSession(app, 'plain@example.com');
    expect(await rolesOf(dataSource, plain.userId)).toEqual(['user']);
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
    expect(bad.json()).toMatchObject({ code: 'permission_denied' });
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

describe('RBAC permissions API (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let logs: string[];
  let admin: { userId: string; cookie: string };

  const BASE = '/admin/rbac/permissions';

  const send = (
    method: Method,
    url: string,
    cookie: string,
    payload?: unknown,
  ) => adminRequest(app, method, url, cookie, payload);

  interface PermissionBody {
    id: string;
    name: string;
    description: string | null;
    actions: string[];
  }

  const byName = async (name: string): Promise<PermissionBody> => {
    const list = (await send('GET', BASE, admin.cookie)).json<
      PermissionBody[]
    >();
    const found = list.find((p) => p.name === name);
    if (found === undefined) throw new Error(`no permission ${name}`);
    return found;
  };

  const actionsInDb = async (name: string): Promise<string[]> =>
    (
      await dataSource.query<{ name: string }[]>(
        `SELECT pa.name FROM permission_actions pa
           JOIN permissions p ON p.id = pa.permission_id
          WHERE p.name = $1 ORDER BY pa.name`,
        [name],
      )
    ).map((r) => r.name);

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

  it('create returns sorted normalised actions', async () => {
    const v0 = await version(dataSource);
    const res = await send('POST', BASE, admin.cookie, {
      name: ' Reports ',
      description: ' Monthly ',
      actions: [' Write ', 'READ', 'export'],
    });
    expect(res.statusCode).toBe(201);
    const body = res.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual([
      'actions',
      'createdAt',
      'description',
      'id',
      'name',
      'updatedAt',
    ]);
    expect(body).toMatchObject({
      name: 'reports',
      description: 'Monthly',
      actions: ['export', 'read', 'write'],
    });
    expect(await version(dataSource)).toBe(v0 + 1);
    expect(await byName('reports')).toMatchObject({
      actions: ['export', 'read', 'write'],
    });
    expect(
      logs.some(
        (l) =>
          l.includes('"event":"rbac.admin_change"') &&
          l.includes('"operation":"permission.create"'),
      ),
    ).toBe(true);
  });

  it('a 400 on an admin route is audited', async () => {
    const v = await version(dataSource);
    const res = await send('POST', BASE, admin.cookie, {
      name: 'reports',
      actions: ['Read', 'read'],
    });
    expect(res.statusCode).toBe(400);
    expect(await version(dataSource)).toBe(v);
    expect(
      logs.some(
        (l) =>
          l.includes('"event":"rbac.admin_rejected"') &&
          l.includes('"operation":"PermissionsController.create"') &&
          l.includes('"status":400'),
      ),
    ).toBe(true);
  });

  it('replace updates fields and the action set; delete removes it', async () => {
    const created = (
      await send('POST', BASE, admin.cookie, {
        name: 'reports',
        actions: ['read', 'write'],
      })
    ).json<PermissionBody>();
    const v = await version(dataSource);

    const res = await send('PUT', `${BASE}/${created.id}`, admin.cookie, {
      name: 'docs2',
      description: 'd',
      actions: ['write', 'archive'],
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      id: created.id,
      name: 'docs2',
      description: 'd',
      actions: ['archive', 'write'],
    });
    expect(await actionsInDb('docs2')).toEqual(['archive', 'write']);
    expect(await version(dataSource)).toBe(v + 1);

    // Only the actions change: updatedAt still moves.
    const before = res.json<{ updatedAt: string }>().updatedAt;
    const actionsOnly = await send(
      'PUT',
      `${BASE}/${created.id}`,
      admin.cookie,
      {
        name: 'docs2',
        description: 'd',
        actions: ['write', 'archive', 'zip'],
      },
    );
    expect(actionsOnly.statusCode).toBe(200);
    expect(
      new Date(actionsOnly.json<{ updatedAt: string }>().updatedAt).getTime(),
    ).toBeGreaterThan(new Date(before).getTime());
    expect((await byName('docs2')).actions).toEqual([
      'archive',
      'write',
      'zip',
    ]);

    const del = await send('DELETE', `${BASE}/${created.id}`, admin.cookie);
    expect(del.statusCode).toBe(204);
    expect(await actionsInDb('docs2')).toEqual([]);
    expect(await version(dataSource)).toBe(v + 3);
  });

  it("another permission's explicit grant on the same action name does not block", async () => {
    const other = await send('POST', BASE, admin.cookie, {
      name: 'reports',
      actions: ['read', 'write'],
    });
    expect(other.statusCode).toBe(201);
    await insertGrant(dataSource, {
      role: 'user',
      permission: 'reports',
      actions: ['read'],
    });
    const mine = await send('POST', BASE, admin.cookie, {
      name: 'notes',
      actions: ['read', 'write'],
    });
    const { id } = mine.json<PermissionBody>();

    const res = await send('PUT', `${BASE}/${id}`, admin.cookie, {
      name: 'notes',
      actions: ['write'],
    });
    expect(res.statusCode).toBe(200);
    expect(await actionsInDb('notes')).toEqual(['write']);
    expect(await actionsInDb('reports')).toEqual(['read', 'write']);
  });

  it('action added later is covered by all-actions grants, not by explicit ones', async () => {
    const users = await byName('users');
    // Registration after the bootstrap assigns `user`.
    const plain = await createSession(app, 'plain@example.com');
    expect(await rolesOf(dataSource, plain.userId)).toEqual(['user']);
    const policy = app.get(PolicyService);

    const res = await send('PUT', `${BASE}/${users.id}`, admin.cookie, {
      name: 'users',
      description: users.description ?? undefined,
      actions: [...users.actions, 'export'],
    });
    expect(res.statusCode).toBe(200);
    expect(res.json<PermissionBody>().actions).toContain('export');

    expect((await policy.decide(admin.userId, 'users', 'export')).allowed).toBe(
      true,
    );
    expect((await policy.decide(plain.userId, 'users', 'export')).allowed).toBe(
      false,
    );
  });

  it('removing users.read (used by the explicit user grant) → 409 action_in_use; data and version unchanged', async () => {
    const users = await byName('users');
    const v = await version(dataSource);

    const res = await send('PUT', `${BASE}/${users.id}`, admin.cookie, {
      name: 'renamed',
      actions: users.actions.filter((a) => a !== 'read'),
    });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'action_in_use' });
    expect(await version(dataSource)).toBe(v);
    expect(await byName('users')).toMatchObject({ actions: users.actions });
  });

  it('an action only all-actions grants cover can be removed', async () => {
    const users = await byName('users');
    const res = await send('PUT', `${BASE}/${users.id}`, admin.cookie, {
      name: 'users',
      actions: users.actions.filter((a) => a !== 'list'),
    });
    expect(res.statusCode).toBe(200);
    expect((await byName('users')).actions).not.toContain('list');
  });

  it('renaming rbac or removing manage → 409 last_admin; rollback leaves name, actions and version as before', async () => {
    const rbac = await byName('rbac');
    const v = await version(dataSource);

    const rename = await send('PUT', `${BASE}/${rbac.id}`, admin.cookie, {
      name: 'rbac2',
      actions: rbac.actions,
    });
    expect(rename.statusCode).toBe(409);
    expect(rename.json()).toMatchObject({ code: 'last_admin' });

    const drop = await send('PUT', `${BASE}/${rbac.id}`, admin.cookie, {
      name: 'rbac',
      actions: ['other'],
    });
    expect(drop.statusCode).toBe(409);
    expect(drop.json()).toMatchObject({ code: 'last_admin' });

    expect(await version(dataSource)).toBe(v);
    expect(await byName('rbac')).toMatchObject({
      id: rbac.id,
      actions: rbac.actions,
    });
    expect(await actionsInDb('rbac2')).toEqual([]);
  });

  it('delete with grants → 409 in_use; duplicate name → 409 name_taken', async () => {
    const users = await byName('users');
    const v = await version(dataSource);

    const del = await send('DELETE', `${BASE}/${users.id}`, admin.cookie);
    expect(del.statusCode).toBe(409);
    expect(del.json()).toMatchObject({ code: 'in_use' });

    const dup = await send('POST', BASE, admin.cookie, {
      name: ' Users ',
      actions: ['read'],
    });
    expect(dup.statusCode).toBe(409);
    expect(dup.json()).toMatchObject({ code: 'name_taken' });

    expect(await version(dataSource)).toBe(v);
    expect(await byName('users')).toMatchObject({ actions: users.actions });
  });

  it('unknown id → 404; non-admin → 403; logs never contain the description', async () => {
    const UNKNOWN = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
    for (const res of [
      await send('PUT', `${BASE}/${UNKNOWN}`, admin.cookie, {
        name: 'x',
        actions: ['a'],
      }),
      await send('DELETE', `${BASE}/${UNKNOWN}`, admin.cookie),
    ]) {
      expect(res.statusCode).toBe(404);
    }
    const plain = await createSession(app, 'plain@example.com');
    expect((await send('GET', BASE, plain.cookie)).statusCode).toBe(403);

    await send('POST', BASE, admin.cookie, {
      name: 'secretperm',
      description: 'secret-desc',
      actions: ['read'],
    });
    await send('POST', BASE, admin.cookie, {
      name: 'secretperm',
      description: 'secret-desc',
      actions: ['read'],
    });
    expect(logs.join('\n')).not.toContain('secret-desc');
  });
});

describe('RBAC grants API (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let logs: string[];
  let admin: { userId: string; cookie: string };

  const BASE = '/admin/rbac/grants';
  const UNKNOWN = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';

  const send = (
    method: Method,
    url: string,
    cookie: string,
    payload?: unknown,
  ) => adminRequest(app, method, url, cookie, payload);

  interface GrantBody {
    id: string;
    roleId: string;
    permissionId: string;
    allActions: boolean;
    actions: string[];
  }

  let roleId: string;
  let permId: string;

  const grantsInDb = async (): Promise<number> =>
    Number(
      (
        await dataSource.query<{ n: string }[]>(
          'SELECT count(*) AS n FROM role_grants WHERE role_id = $1',
          [roleId],
        )
      )[0].n,
    );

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
    roleId = await insertRole(dataSource, 'editor');
    permId = await insertPermission(dataSource, 'reports', [
      'read',
      'write',
      'export',
    ]);
  });

  afterEach(() => jest.restoreAllMocks());

  it('absent or empty actions → allActions true, actions []', async () => {
    const v0 = await version(dataSource);
    const res = await send('POST', BASE, admin.cookie, {
      roleId,
      permissionId: permId,
    });
    expect(res.statusCode).toBe(201);
    expect(Object.keys(res.json<object>()).sort()).toEqual([
      'actions',
      'allActions',
      'createdAt',
      'id',
      'permissionId',
      'roleId',
      'updatedAt',
    ]);
    expect(res.json()).toMatchObject({ allActions: true, actions: [] });
    expect(await version(dataSource)).toBe(v0 + 1);

    await dataSource.query('DELETE FROM role_grants WHERE role_id = $1', [
      roleId,
    ]);
    const empty = await send('POST', BASE, admin.cookie, {
      roleId,
      permissionId: permId,
      actions: [],
    });
    expect(empty.statusCode).toBe(201);
    expect(empty.json()).toMatchObject({ allActions: true, actions: [] });
  });

  it('explicit actions are normalised and returned sorted; list shows them', async () => {
    const res = await send('POST', BASE, admin.cookie, {
      roleId: roleId.toUpperCase(),
      permissionId: permId,
      actions: ['write', ' Read '],
    });
    expect(res.statusCode).toBe(201);
    expect(res.json()).toMatchObject({
      roleId,
      allActions: false,
      actions: ['read', 'write'],
    });
    const list = (await send('GET', BASE, admin.cookie)).json<GrantBody[]>();
    expect(list.find((g) => g.roleId === roleId)).toMatchObject({
      actions: ['read', 'write'],
    });
  });

  it('second grant for the same pair → 409 grant_exists', async () => {
    const body = { roleId, permissionId: permId };
    expect((await send('POST', BASE, admin.cookie, body)).statusCode).toBe(201);
    const v = await version(dataSource);
    const res = await send('POST', BASE, admin.cookie, body);
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'grant_exists' });
    expect(await version(dataSource)).toBe(v);
    expect(await grantsInDb()).toBe(1);
  });

  it('unknown action → 400 unknown_action; unknown role or permission → 404', async () => {
    const v = await version(dataSource);
    const bad = await send('POST', BASE, admin.cookie, {
      roleId,
      permissionId: permId,
      actions: ['read', 'delete'],
    });
    expect(bad.statusCode).toBe(400);
    expect(bad.json()).toMatchObject({ code: 'unknown_action' });
    for (const body of [
      { roleId: UNKNOWN, permissionId: permId },
      { roleId, permissionId: UNKNOWN },
    ]) {
      const res = await send('POST', BASE, admin.cookie, body);
      expect(res.statusCode).toBe(404);
    }
    expect(await version(dataSource)).toBe(v);
    expect(await grantsInDb()).toBe(0);
  });

  it('non-uuid ids → 400; unknown grant id → 404; non-admin → 403', async () => {
    expect(
      (
        await send('PUT', `${BASE}/nope`, admin.cookie, {
          roleId,
          permissionId: permId,
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await send('PUT', `${BASE}/${UNKNOWN}`, admin.cookie, {
          roleId,
          permissionId: permId,
        })
      ).statusCode,
    ).toBe(404);
    expect(
      (await send('DELETE', `${BASE}/${UNKNOWN}`, admin.cookie)).statusCode,
    ).toBe(404);
    const plain = await createSession(app, 'plain@example.com');
    expect((await send('GET', BASE, plain.cookie)).statusCode).toBe(403);
  });

  it('PUT switches explicit → all and the next request sees it', async () => {
    const member = await createSession(app, 'member@example.com');
    await grantRole(dataSource, member.userId, 'editor');
    const policy = app.get(PolicyService);
    const created = (
      await send('POST', BASE, admin.cookie, {
        roleId,
        permissionId: permId,
        actions: ['read'],
      })
    ).json<GrantBody>();
    expect(
      (await policy.decide(member.userId, 'reports', 'export')).allowed,
    ).toBe(false);

    const v = await version(dataSource);
    const res = await send('PUT', `${BASE}/${created.id}`, admin.cookie, {
      roleId,
      permissionId: permId,
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      id: created.id,
      allActions: true,
      actions: [],
    });
    expect(await version(dataSource)).toBe(v + 1);
    expect(
      (await policy.decide(member.userId, 'reports', 'export')).allowed,
    ).toBe(true);

    // and back to explicit
    const back = await send('PUT', `${BASE}/${created.id}`, admin.cookie, {
      roleId,
      permissionId: permId,
      actions: ['write'],
    });
    expect(back.json()).toMatchObject({
      allActions: false,
      actions: ['write'],
    });
    const rows = await dataSource.query<{ action: string }[]>(
      'SELECT action FROM role_grant_actions WHERE grant_id = $1',
      [created.id],
    );
    expect(rows.map((r) => r.action)).toEqual(['write']);
  });

  it('PUT onto a pair another grant holds → 409 grant_exists', async () => {
    const other = await insertRole(dataSource, 'viewer');
    await insertGrant(dataSource, { role: 'viewer', permission: 'reports' });
    const mine = (
      await send('POST', BASE, admin.cookie, { roleId, permissionId: permId })
    ).json<GrantBody>();
    const res = await send('PUT', `${BASE}/${mine.id}`, admin.cookie, {
      roleId: other,
      permissionId: permId,
    });
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'grant_exists' });
  });

  it("deleting a grant works; deleting admin's rbac grant → 409 last_admin and the grant stays", async () => {
    const created = (
      await send('POST', BASE, admin.cookie, { roleId, permissionId: permId })
    ).json<GrantBody>();
    const v = await version(dataSource);
    expect(
      (await send('DELETE', `${BASE}/${created.id}`, admin.cookie)).statusCode,
    ).toBe(204);
    expect(await version(dataSource)).toBe(v + 1);
    expect(await grantsInDb()).toBe(0);

    const adminRole = await roleIdByName(dataSource, 'admin');
    const rbacGrant = (
      await dataSource.query<{ id: string }[]>(
        `SELECT g.id FROM role_grants g JOIN permissions p ON p.id = g.permission_id
          WHERE g.role_id = $1 AND p.name = 'rbac'`,
        [adminRole],
      )
    )[0];
    const v2 = await version(dataSource);
    const res = await send('DELETE', `${BASE}/${rbacGrant.id}`, admin.cookie);
    expect(res.statusCode).toBe(409);
    expect(res.json()).toMatchObject({ code: 'last_admin' });
    expect(await version(dataSource)).toBe(v2);
    expect(
      await dataSource.query('SELECT 1 FROM role_grants WHERE id = $1', [
        rbacGrant.id,
      ]),
    ).toHaveLength(1);
  });

  it('PUT to another permission drops old rows and checks actions against the new one', async () => {
    const other = await insertPermission(dataSource, 'billing', [
      'pay',
      'refund',
    ]);
    const created = (
      await send('POST', BASE, admin.cookie, {
        roleId,
        permissionId: permId,
        actions: ['read', 'write'],
      })
    ).json<GrantBody>();
    const v = await version(dataSource);

    const bad = await send('PUT', `${BASE}/${created.id}`, admin.cookie, {
      roleId,
      permissionId: other,
      actions: ['read'],
    });
    expect(bad.statusCode).toBe(400);
    expect(bad.json()).toMatchObject({ code: 'unknown_action' });
    expect(await version(dataSource)).toBe(v);

    const ok = await send('PUT', `${BASE}/${created.id}`, admin.cookie, {
      roleId,
      permissionId: other,
      actions: ['refund'],
    });
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toMatchObject({
      id: created.id,
      permissionId: other,
      allActions: false,
      actions: ['refund'],
    });
    const rows = await dataSource.query<{ action: string }[]>(
      'SELECT action FROM role_grant_actions WHERE grant_id = $1',
      [created.id],
    );
    expect(rows.map((r) => r.action)).toEqual(['refund']);
    expect(await version(dataSource)).toBe(v + 1);
  });

  describe("PUT on the admin's rbac grant", () => {
    let adminRole: string;
    let rbacPerm: string;
    let grantId: string;

    beforeEach(async () => {
      adminRole = await roleIdByName(dataSource, 'admin');
      const row = (
        await dataSource.query<{ id: string; permission_id: string }[]>(
          `SELECT g.id, g.permission_id FROM role_grants g
             JOIN permissions p ON p.id = g.permission_id
            WHERE g.role_id = $1 AND p.name = 'rbac'`,
          [adminRole],
        )
      )[0];
      grantId = row.id;
      rbacPerm = row.permission_id;
    });

    const put = (body: object) =>
      send('PUT', `${BASE}/${grantId}`, admin.cookie, {
        roleId: adminRole,
        ...body,
      });

    it('narrowing to [manage] or [] (all) stays 200', async () => {
      const narrowed = await put({
        permissionId: rbacPerm,
        actions: ['manage'],
      });
      expect(narrowed.statusCode).toBe(200);
      expect(narrowed.json()).toMatchObject({
        allActions: false,
        actions: ['manage'],
      });
      const all = await put({ permissionId: rbacPerm, actions: [] });
      expect(all.statusCode).toBe(200);
      expect(all.json()).toMatchObject({ allActions: true, actions: [] });
    });

    it('moving it away or dropping manage → 409 last_admin, version unchanged', async () => {
      await insertPermission(dataSource, 'extra', ['a']);
      await dataSource.query(
        `INSERT INTO permission_actions (permission_id, name) VALUES ($1, 'other')`,
        [rbacPerm],
      );
      const extra = (
        await dataSource.query<{ id: string }[]>(
          `SELECT id FROM permissions WHERE name = 'extra'`,
        )
      )[0].id;
      const v = await version(dataSource);
      for (const body of [
        { permissionId: extra },
        { permissionId: rbacPerm, actions: ['other'] },
      ]) {
        const res = await put(body);
        expect(res.statusCode).toBe(409);
        expect(res.json()).toMatchObject({ code: 'last_admin' });
      }
      expect(await version(dataSource)).toBe(v);
      const [row] = await dataSource.query<
        { permission_id: string; all_actions: boolean }[]
      >('SELECT permission_id, all_actions FROM role_grants WHERE id = $1', [
        grantId,
      ]);
      expect(row).toEqual({ permission_id: rbacPerm, all_actions: true });
    });
  });

  it('logs never contain the request body', async () => {
    await send('POST', BASE, admin.cookie, {
      roleId,
      permissionId: permId,
      actions: ['secret-action'],
    });
    expect(logs.join('\n')).not.toContain('secret-action');
  });
});

describe('RBAC user roles (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let config: ConfigService;
  let logs: string[];
  let mails: { to: string; text: string }[];

  const BASE = '/admin/rbac/users';
  const UNKNOWN = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
  const PASSWORD = 'abcdefg1';

  const send = (
    method: Method,
    url: string,
    cookie: string,
    payload?: unknown,
  ) => adminRequest(app, method, url, cookie, payload);
  const rolesUrl = (userId: string) => `${BASE}/${userId}/roles`;
  const register = (email: string) =>
    jsonPost(app)('/registration', { email, password: PASSWORD });
  const probe = (cookie: string) =>
    app.inject({
      method: 'GET',
      url: '/probe/docs/known',
      headers: { cookie },
    });

  const adminRows = async (): Promise<number> =>
    Number(
      (
        await dataSource.query<{ n: string }[]>(
          `SELECT count(*) AS n FROM user_roles ur
             JOIN roles r ON r.id = ur.role_id WHERE r.name = 'admin'`,
        )
      )[0].n,
    );

  /**
   * Holds the policy-state row lock from a separate connection, so concurrent
   * writers queue on it in a known order. `waiters(n)` resolves once `n`
   * sessions are blocked on a lock.
   */
  let releaseHeld: (() => Promise<void>) | null = null;

  async function holdPolicyLock() {
    const holder = dataSource.createQueryRunner();
    await holder.connect();
    await holder.startTransaction();
    await holder.query(
      'SELECT 1 FROM rbac_policy_state WHERE id = 1 FOR UPDATE',
    );
    const release = async (): Promise<void> => {
      if (releaseHeld === null) return;
      releaseHeld = null;
      await holder.commitTransaction();
      await holder.release();
    };
    releaseHeld = release;
    return {
      async waiters(n: number): Promise<void> {
        for (let i = 0; i < 400; i++) {
          const [row] = await dataSource.query<{ n: number }[]>(
            `SELECT count(*)::int AS n FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock'`,
          );
          if (row.n >= n) return;
          await new Promise((r) => setTimeout(r, 10));
        }
        throw new Error(`fewer than ${n} sessions waiting on a lock`);
      },
      release,
    };
  }

  beforeAll(async () => {
    ({ app, dataSource, config } = await createE2eApp({
      mailer: {
        send: (m) => {
          mails.push(m);
          return Promise.resolve();
        },
      },
      extraImports: [ProbeModule],
    }));
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    logs = [];
    mails = [];
    captureLogs(logs);
    await truncateAll(dataSource);
    await resetRbac(dataSource);
  });

  afterEach(async () => {
    // A failed test must not leave the lock held for the next TRUNCATE.
    await releaseHeld?.();
    jest.restoreAllMocks();
  });

  it('registration with confirmation off gives the user role', async () => {
    const admin = await bootstrapWithAdmin(app, dataSource);
    const v = await version(dataSource);

    const reg = await register('new@example.com');
    expect(reg.statusCode).toBe(201);
    const userId = reg.json<{ id: string }>().id;

    expect(await version(dataSource)).toBe(v + 1);
    const res = await send('GET', rolesUrl(userId), admin.cookie);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({
      userId,
      roleIds: [await roleIdByName(dataSource, 'user')],
    });
  });

  it('registration with OTP confirmation gives the role on confirm, not before', async () => {
    const admin = await bootstrapWithAdmin(app, dataSource);
    installConfigOverrides(config, () => ({
      REGISTRATION_CONFIRMATION_ENABLED: 'true',
      REGISTRATION_CONFIRMATION_METHOD: 'otp',
    }));
    const v = await version(dataSource);

    const reg = await register('pending@example.com');
    expect(reg.statusCode).toBe(202);
    const { attemptId } = reg.json<{ attemptId: string }>();
    const userId = (
      await dataSource.query<{ id: string }[]>(
        `SELECT id FROM users WHERE email = 'pending@example.com'`,
      )
    )[0].id;

    const before = await send('GET', rolesUrl(userId), admin.cookie);
    expect(before.json()).toEqual({ userId, roleIds: [] });
    expect(await version(dataSource)).toBe(v);

    const code = otpFrom(mails[mails.length - 1].text);
    const confirm = await jsonPost(app)('/registration/confirm/otp', {
      attemptId,
      code,
    });
    expect(confirm.statusCode).toBe(200);

    const after = await send('GET', rolesUrl(userId), admin.cookie);
    expect(after.json()).toEqual({
      userId,
      roleIds: [await roleIdByName(dataSource, 'user')],
    });
    expect(await version(dataSource)).toBe(v + 1);
  });

  it.each(['registration', 'bootstrap'] as const)(
    'bootstrap and a concurrent activation give the user role once (%s takes the lock first)',
    async (first) => {
      const { userId: adminId } = await createSession(app, 'admin@example.com');
      const lock = await holdPolicyLock();
      const bootstrap = () => app.get(RbacBootstrapService).run(adminId);

      let outcome: Promise<string>;
      let reg: ReturnType<typeof register>;
      if (first === 'registration') {
        reg = register('racer@example.com');
        await lock.waiters(1);
        outcome = bootstrap();
      } else {
        outcome = bootstrap();
        await lock.waiters(1);
        reg = register('racer@example.com');
      }
      await lock.waiters(2);
      await lock.release();

      expect(await outcome).toBe('bootstrapped');
      const res = await reg;
      expect(res.statusCode).toBe(201);
      const userId = res.json<{ id: string }>().id;
      expect(await rolesOf(dataSource, userId)).toEqual(['user']);
      expect(await rolesOf(dataSource, adminId)).toEqual(['admin']);
    },
    15_000,
  );

  it('PUT [] removes every role → next probe request 403 with the same cookie', async () => {
    const admin = await bootstrapWithAdmin(app, dataSource);
    await insertPermission(dataSource, 'docs', ['read']);
    await insertRole(dataSource, 'reader');
    await insertGrant(dataSource, { role: 'reader', permission: 'docs' });
    const user = await createSession(app, 'reader@example.com');
    await grantRole(dataSource, user.userId, 'reader');
    expect((await probe(user.cookie)).statusCode).toBe(200);
    const v = await version(dataSource);

    const res = await send('PUT', rolesUrl(user.userId), admin.cookie, {
      roleIds: [],
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ userId: user.userId, roleIds: [] });
    expect(await rolesOf(dataSource, user.userId)).toEqual([]);
    expect(await version(dataSource)).toBe(v + 1);

    const denied = await probe(user.cookie);
    expect(denied.statusCode).toBe(403);
    expect(denied.json()).toMatchObject({ code: 'permission_denied' });
  });

  it('PUT replaces the set, accepts upper-case ids and returns them sorted', async () => {
    const admin = await bootstrapWithAdmin(app, dataSource);
    const user = await createSession(app, 'member@example.com');
    const ids = [
      await insertRole(dataSource, 'editor'),
      await insertRole(dataSource, 'viewer'),
    ];

    const res = await send('PUT', rolesUrl(user.userId), admin.cookie, {
      roleIds: ids.map((id) => id.toUpperCase()),
    });
    expect(res.statusCode).toBe(200);
    expect(Object.keys(res.json<object>()).sort()).toEqual([
      'roleIds',
      'userId',
    ]);
    expect(res.json()).toEqual({ userId: user.userId, roleIds: ids.sort() });
    expect(res.body).not.toContain('member@example.com');
    expect(await rolesOf(dataSource, user.userId)).toEqual([
      'editor',
      'viewer',
    ]);
  });

  it('admin removing their own admin role while another admin exists → 200; when last → 409 last_admin, roles unchanged', async () => {
    const a = await bootstrapWithAdmin(app, dataSource);
    const b = await createSession(app, 'b@example.com');
    await grantRole(dataSource, b.userId, 'admin');
    const userRole = await roleIdByName(dataSource, 'user');

    const own = await send('PUT', rolesUrl(a.userId), a.cookie, {
      roleIds: [userRole],
    });
    expect(own.statusCode).toBe(200);
    expect(own.json()).toEqual({ userId: a.userId, roleIds: [userRole] });

    const v = await version(dataSource);
    const last = await send('PUT', rolesUrl(b.userId), b.cookie, {
      roleIds: [],
    });
    expect(last.statusCode).toBe(409);
    expect(last.json()).toMatchObject({ code: 'last_admin' });
    expect(await rolesOf(dataSource, b.userId)).toEqual(['admin', 'user']);
    expect(await version(dataSource)).toBe(v);
  });

  it('parallel removals keep one admin', async () => {
    const a = await bootstrapWithAdmin(app, dataSource);
    const b = await createSession(app, 'b@example.com');
    await grantRole(dataSource, b.userId, 'admin');
    expect(await adminRows()).toBe(2);

    // Both pass the guard as admins, then queue on the policy lock.
    const lock = await holdPolicyLock();
    const requests = Promise.all([
      send('PUT', rolesUrl(b.userId), a.cookie, { roleIds: [] }),
      send('PUT', rolesUrl(a.userId), b.cookie, { roleIds: [] }),
    ]);
    await lock.waiters(2);
    await lock.release();

    const results = await requests;
    expect(results.map((r) => r.statusCode).sort()).toEqual([200, 409]);
    expect(results.find((r) => r.statusCode === 409)?.json()).toMatchObject({
      code: 'last_admin',
    });
    expect(await adminRows()).toBe(1);
  });

  it('unknown user → 404; unknown role id → 404; bad input → 400', async () => {
    const admin = await bootstrapWithAdmin(app, dataSource);
    const user = await createSession(app, 'member@example.com');
    const userRole = await roleIdByName(dataSource, 'user');
    const v = await version(dataSource);

    for (const res of [
      await send('GET', rolesUrl(UNKNOWN), admin.cookie),
      await send('PUT', rolesUrl(UNKNOWN), admin.cookie, { roleIds: [] }),
      await send('PUT', rolesUrl(user.userId), admin.cookie, {
        roleIds: [userRole, UNKNOWN],
      }),
    ]) {
      expect(res.statusCode).toBe(404);
      expect(res.json()).toMatchObject({ code: 'not_found' });
    }
    for (const res of [
      await send('GET', rolesUrl('not-a-uuid'), admin.cookie),
      await send('PUT', rolesUrl(user.userId), admin.cookie, {
        roleIds: [userRole, userRole.toUpperCase()],
      }),
      await send('PUT', rolesUrl(user.userId), admin.cookie, {}),
    ]) {
      expect(res.statusCode).toBe(400);
    }
    expect(await rolesOf(dataSource, user.userId)).toEqual(['user']);
    expect(await version(dataSource)).toBe(v);
  });

  it('non-admin → 403 before lookup', async () => {
    await bootstrapWithAdmin(app, dataSource);
    const user = await createSession(app, 'member@example.com');
    for (const res of [
      await send('GET', rolesUrl(UNKNOWN), user.cookie),
      await send('PUT', rolesUrl(user.userId), user.cookie, { roleIds: [] }),
    ]) {
      expect(res.statusCode).toBe(403);
    }
    expect(await rolesOf(dataSource, user.userId)).toEqual(['user']);
  });
});
