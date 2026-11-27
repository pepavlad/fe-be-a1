import { Logger } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { getRepositoryToken } from '@nestjs/typeorm';

import { ConfigService } from '@/core/config/config.service';
import { GrantAction } from '@/modules/rbac/entities/grant-action.entity';
import { Grant } from '@/modules/rbac/entities/grant.entity';
import { PermissionAction } from '@/modules/rbac/entities/permission-action.entity';
import { Permission } from '@/modules/rbac/entities/permission.entity';
import { Role } from '@/modules/rbac/entities/role.entity';
import { UserRole } from '@/modules/rbac/entities/user-role.entity';
import { PolicyService } from '@/modules/rbac/policy.service';
import { PolicyStateService } from '@/modules/rbac/policy-state.service';
import { RbacAuditService } from '@/modules/rbac/rbac-audit.service';
import { RbacBootstrapService } from '@/modules/rbac/rbac-bootstrap.service';
import { PolicyRows } from '@/modules/rbac/rbac.types';
import { UsersService } from '@/modules/users/users.service';

/** Records what happened, in order, across the transaction boundary. */
const events: string[] = [];

jest.mock('typeorm-transactional', () => ({
  runInTransaction: async (fn: () => Promise<unknown>) => {
    events.push('begin');
    const result = await fn();
    events.push('commit');
    return result;
  },
}));

const ADMIN = '00000000-0000-4000-8000-00000000000a';
const ACTIVE = '00000000-0000-4000-8000-00000000000b';
const ALREADY = '00000000-0000-4000-8000-00000000000c';

function repo(prefix: string) {
  let n = 0;
  return {
    save: jest.fn((input: object) => {
      events.push(`${prefix}.save`);
      return Promise.resolve({ id: `${prefix}-${++n}`, ...input });
    }),
    insert: jest.fn<Promise<undefined>, [object[]]>(() => {
      events.push(`${prefix}.insert`);
      return Promise.resolve(undefined);
    }),
    find: jest.fn().mockResolvedValue([]),
  };
}

function deps() {
  const state = {
    lock: jest.fn(() => {
      events.push('lock');
      return Promise.resolve(4);
    }),
    isEmpty: jest.fn().mockResolvedValue(true),
    adminExists: jest.fn().mockResolvedValue(true),
    bump: jest.fn(() => {
      events.push('bump');
      return Promise.resolve(5);
    }),
    loadRows: jest.fn(() => {
      events.push('loadRows');
      return Promise.resolve(emptyRows(5));
    }),
  };
  const audit = {
    adminChange: jest.fn(() => events.push('audit')),
    policyReloaded: jest.fn(),
    policyReloadFailed: jest.fn(),
  };
  const users = {
    findById: jest
      .fn()
      .mockResolvedValue({ id: ADMIN, email: 'a@b.co', status: 'active' }),
    listActiveIds: jest.fn().mockResolvedValue([ADMIN, ACTIVE, ALREADY]),
  };
  const config = { get: jest.fn().mockReturnValue(ADMIN) };
  const repos = {
    roles: repo('roles'),
    permissions: repo('permissions'),
    permissionActions: repo('permissionActions'),
    grants: repo('grants'),
    grantActions: repo('grantActions'),
    userRoles: repo('userRoles'),
  };
  return { state, audit, users, config, repos };
}

type Deps = ReturnType<typeof deps>;

function emptyRows(version: number): PolicyRows {
  return {
    version,
    roleIds: [],
    permissions: [],
    permissionActions: [],
    grants: [],
    grantActions: [],
  };
}

function create(d: Deps = deps()) {
  const service = new RbacBootstrapService(
    d.state as unknown as PolicyStateService,
    d.audit as unknown as RbacAuditService,
    d.users as unknown as UsersService,
    d.config as unknown as ConfigService,
    d.repos.roles as never,
    d.repos.permissions as never,
    d.repos.permissionActions as never,
    d.repos.grants as never,
    d.repos.grantActions as never,
    d.repos.userRoles as never,
  );
  return { ...d, service };
}

function expectNoWrites(d: Deps) {
  for (const r of Object.values(d.repos)) {
    expect(r.save).not.toHaveBeenCalled();
    expect(r.insert).not.toHaveBeenCalled();
  }
  expect(d.state.bump).not.toHaveBeenCalled();
  expect(d.audit.adminChange).not.toHaveBeenCalled();
}

let logs: { level: string; message: string }[];

beforeEach(() => {
  events.length = 0;
  logs = [];
  for (const level of ['log', 'warn', 'error'] as const) {
    jest
      .spyOn(Logger.prototype, level)
      .mockImplementation((message: unknown) => {
        logs.push({ level, message: String(message) });
      });
  }
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('RbacBootstrapService.run', () => {
  it('non-empty config → skipped, no writes', async () => {
    const f = create();
    f.state.isEmpty.mockResolvedValue(false);

    await expect(f.service.run(ADMIN)).resolves.toBe('skipped');

    expect(events.slice(0, 2)).toEqual(['begin', 'lock']);
    expect(f.users.findById).not.toHaveBeenCalled();
    expectNoWrites(f);
    expect(logs).toEqual([
      { level: 'log', message: expect.stringContaining('not empty') as string },
    ]);
  });

  it('empty id → warn, skipped, no writes', async () => {
    const f = create();

    await expect(f.service.run('')).resolves.toBe('skipped');

    expect(f.state.lock).toHaveBeenCalled();
    expect(f.users.findById).not.toHaveBeenCalled();
    expectNoWrites(f);
    expect(logs).toEqual([
      {
        level: 'warn',
        message: expect.stringContaining(
          'RBAC_BOOTSTRAP_ADMIN_USER_ID',
        ) as string,
      },
    ]);
  });

  it('unknown user → throws, no bump', async () => {
    const f = create();
    f.users.findById.mockResolvedValue(null);

    const error = await f.service.run(ADMIN).catch((e: unknown) => e);

    expect(error).toEqual(
      new Error('RBAC_BOOTSTRAP_ADMIN_USER_ID does not name an existing user'),
    );
    expect(String(error)).not.toContain(ADMIN);
    expect(f.users.findById).toHaveBeenCalledWith(ADMIN);
    expectNoWrites(f);
  });

  it('no admin after the writes → throws', async () => {
    const f = create();
    f.state.adminExists.mockResolvedValue(false);

    await expect(f.service.run(ADMIN)).rejects.toThrow(
      'RBAC bootstrap left no user with rbac@manage',
    );

    expect(f.repos.userRoles.insert).toHaveBeenCalled();
    expect(f.state.bump).not.toHaveBeenCalled();
    expect(f.audit.adminChange).not.toHaveBeenCalled();
    expect(events).not.toContain('commit');
  });

  it('writes the catalog and the roles, bumps, then audits after commit', async () => {
    const f = create();
    f.repos.userRoles.find.mockResolvedValue([{ userId: ALREADY }]);

    await expect(f.service.run(ADMIN)).resolves.toBe('bootstrapped');

    expect(f.repos.roles.save).toHaveBeenNthCalledWith(1, {
      name: 'admin',
      description: null,
    });
    expect(f.repos.roles.save).toHaveBeenNthCalledWith(2, {
      name: 'user',
      description: null,
    });
    // roles-1 = admin, roles-2 = user; the admin only gets admin, ALREADY is skipped.
    expect(f.repos.userRoles.insert).toHaveBeenCalledWith([
      { userId: ADMIN, roleId: 'roles-1' },
      { userId: ACTIVE, roleId: 'roles-2' },
    ]);
    expect(f.audit.adminChange).toHaveBeenCalledWith({
      actorUserId: 'system',
      operation: 'bootstrap',
      entityType: 'policy',
      entityId: 'rbac',
      policyVersion: 5,
    });
    expect(events.slice(0, 2)).toEqual(['begin', 'lock']);
    expect(events.slice(-3)).toEqual(['bump', 'commit', 'audit']);
  });
});

describe('RbacBootstrapService.run edge cases', () => {
  it('an upper-case admin id gets only admin, under the stored id', async () => {
    const f = create();

    await expect(f.service.run(ADMIN.toUpperCase())).resolves.toBe(
      'bootstrapped',
    );

    expect(f.repos.userRoles.insert).toHaveBeenCalledTimes(1);
    expect(f.repos.userRoles.insert).toHaveBeenCalledWith([
      { userId: ADMIN, roleId: 'roles-1' },
      { userId: ACTIVE, roleId: 'roles-2' },
      { userId: ALREADY, roleId: 'roles-2' },
    ]);
  });

  it('inserts many user roles in chunks of at most 1000 rows', async () => {
    const f = create();
    const others = Array.from(
      { length: 2500 },
      (_, i) => `00000000-0000-4000-9000-${String(i).padStart(12, '0')}`,
    );
    f.users.listActiveIds.mockResolvedValue([ADMIN, ...others]);

    await expect(f.service.run(ADMIN)).resolves.toBe('bootstrapped');

    const calls = f.repos.userRoles.insert.mock.calls.map((c) => c[0]);
    expect(calls.map((rows) => rows.length)).toEqual([1000, 1000, 501]);
    expect(calls.flat()).toEqual([
      { userId: ADMIN, roleId: 'roles-1' },
      ...others.map((userId) => ({ userId, roleId: 'roles-2' })),
    ]);
  });
});

describe('RbacBootstrapService init order (R1)', () => {
  async function initModule(d: Deps) {
    const moduleRef = await Test.createTestingModule({
      // PolicyService first: Nest starts both hooks together, in this order.
      providers: [
        PolicyService,
        RbacBootstrapService,
        { provide: PolicyStateService, useValue: d.state },
        { provide: RbacAuditService, useValue: d.audit },
        { provide: UsersService, useValue: d.users },
        { provide: ConfigService, useValue: d.config },
        { provide: getRepositoryToken(Role), useValue: d.repos.roles },
        {
          provide: getRepositoryToken(Permission),
          useValue: d.repos.permissions,
        },
        {
          provide: getRepositoryToken(PermissionAction),
          useValue: d.repos.permissionActions,
        },
        { provide: getRepositoryToken(Grant), useValue: d.repos.grants },
        {
          provide: getRepositoryToken(GrantAction),
          useValue: d.repos.grantActions,
        },
        { provide: getRepositoryToken(UserRole), useValue: d.repos.userRoles },
      ],
    }).compile();
    return moduleRef;
  }

  it('the bootstrap commits before PolicyService loads its first snapshot', async () => {
    const d = deps();
    const moduleRef = await initModule(d);

    await moduleRef.init();

    expect(d.config.get).toHaveBeenCalledWith('RBAC_BOOTSTRAP_ADMIN_USER_ID');
    expect(d.state.loadRows).toHaveBeenCalledTimes(1);
    expect(events.indexOf('loadRows')).toBeGreaterThan(
      events.indexOf('commit'),
    );
    await moduleRef.close();
  });

  it('a bootstrap failure aborts startup without loading the snapshot', async () => {
    const d = deps();
    d.users.findById.mockResolvedValue(null);
    const moduleRef = await initModule(d);

    await expect(moduleRef.init()).rejects.toThrow(
      'RBAC_BOOTSTRAP_ADMIN_USER_ID does not name an existing user',
    );

    expect(d.state.loadRows).not.toHaveBeenCalled();
  });
});
