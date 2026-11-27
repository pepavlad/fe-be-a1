import { NestFastifyApplication } from '@nestjs/platform-fastify';
import { DataSource } from 'typeorm';

import { PolicyService } from '@/modules/rbac/policy.service';
import { RbacBootstrapService } from '@/modules/rbac/rbac-bootstrap.service';
import { AccessDeniedError } from '@/modules/rbac/rbac.errors';
import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';

import { captureLogs, createE2eApp, truncateAll } from '../utils/e2e-app';
import {
  bootstrapWithAdmin,
  createSession,
  insertRole,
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
