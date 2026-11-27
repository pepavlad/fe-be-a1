import { NotFoundError } from '@/modules/rbac/rbac.errors';
import { UserRolesService } from '@/modules/rbac/user-roles.service';

const events: string[] = [];
const onCommit: (() => void)[] = [];

jest.mock('typeorm-transactional', () => ({
  runInTransaction: async (fn: () => Promise<unknown>) => {
    events.push('begin');
    const result = await fn();
    events.push('commit');
    return result;
  },
  runOnTransactionCommit: (cb: () => void) => {
    onCommit.push(cb);
  },
}));

const ACTOR = 'actor-1';
const USER = '1f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b01';
const ROLE_A = '2f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b02';
const ROLE_B = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b03';
const USER_ROLE_ID = '4f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b04';

function setup(
  opts: {
    userExists?: boolean;
    rolesFound?: number;
    userRole?: boolean;
    inserted?: boolean;
  } = {},
) {
  events.length = 0;
  onCommit.length = 0;
  const writer = {
    mutate: jest.fn(
      async (
        _ctx: unknown,
        change: () => Promise<{ result: unknown; entityId: string }>,
      ) => (await change()).result,
    ),
  };
  const users = {
    findById: jest
      .fn()
      .mockResolvedValue(opts.userExists === false ? null : { id: USER }),
  };
  const state = {
    lock: jest.fn(() => {
      events.push('lock');
      return Promise.resolve(5);
    }),
    bump: jest.fn(() => {
      events.push('bump');
      return Promise.resolve(6);
    }),
  };
  const audit = {
    policyVersionChanged: jest.fn(),
    defaultRoleMissing: jest.fn(),
  };
  const execute = jest.fn(() => {
    events.push('insert');
    return Promise.resolve({
      raw: opts.inserted === false ? [] : [{ user_id: USER }],
    });
  });
  // Fluent insert builder: every step returns the builder, `execute` ends it.
  const qb: Record<string, jest.Mock> = { execute };
  for (const step of ['insert', 'into', 'values', 'orIgnore', 'returning']) {
    qb[step] = jest.fn(() => qb);
  }
  const userRoles = {
    find: jest.fn().mockResolvedValue([{ roleId: ROLE_B }, { roleId: ROLE_A }]),
    delete: jest.fn().mockResolvedValue({ affected: 1 }),
    insert: jest.fn().mockResolvedValue(undefined),
    createQueryBuilder: jest.fn(() => qb),
  };
  const roles = {
    countBy: jest.fn().mockResolvedValue(opts.rolesFound ?? 2),
    findOneBy: jest
      .fn()
      .mockResolvedValue(
        opts.userRole === false ? null : { id: USER_ROLE_ID, name: 'user' },
      ),
  };
  const service = new UserRolesService(
    writer as never,
    state as never,
    audit as never,
    users as never,
    userRoles as never,
    roles as never,
  );
  return { service, writer, users, state, audit, userRoles, roles, qb };
}

describe('UserRolesService', () => {
  describe('get', () => {
    it('returns only userId and the sorted role ids', async () => {
      const f = setup();
      expect(await f.service.get(USER)).toEqual({
        userId: USER,
        roleIds: [ROLE_A, ROLE_B],
      });
    });

    it('unknown user → NotFoundError', async () => {
      const f = setup({ userExists: false });
      await expect(f.service.get(USER)).rejects.toBeInstanceOf(NotFoundError);
    });
  });

  describe('replace', () => {
    it('replaces the links through the writer and returns them sorted', async () => {
      const f = setup();
      const view = await f.service.replace(ACTOR, USER, [ROLE_B, ROLE_A]);
      expect(view).toEqual({ userId: USER, roleIds: [ROLE_A, ROLE_B] });
      expect(f.writer.mutate).toHaveBeenCalledWith(
        {
          actorUserId: ACTOR,
          operation: 'user_roles.replace',
          entityType: 'user_roles',
        },
        expect.any(Function),
      );
      expect(f.userRoles.delete).toHaveBeenCalledWith({ userId: USER });
      expect(f.userRoles.insert).toHaveBeenCalledWith([
        { userId: USER, roleId: ROLE_B },
        { userId: USER, roleId: ROLE_A },
      ]);
    });

    it('[] removes every link and inserts nothing', async () => {
      const f = setup();
      expect(await f.service.replace(ACTOR, USER, [])).toEqual({
        userId: USER,
        roleIds: [],
      });
      expect(f.userRoles.delete).toHaveBeenCalledWith({ userId: USER });
      expect(f.userRoles.insert).not.toHaveBeenCalled();
      expect(f.roles.countBy).not.toHaveBeenCalled();
    });

    it('unknown user → NotFoundError, nothing written', async () => {
      const f = setup({ userExists: false });
      await expect(
        f.service.replace(ACTOR, USER, [ROLE_A]),
      ).rejects.toBeInstanceOf(NotFoundError);
      expect(f.userRoles.delete).not.toHaveBeenCalled();
    });

    it('any unknown role → NotFoundError, nothing written', async () => {
      const f = setup({ rolesFound: 1 });
      await expect(
        f.service.replace(ACTOR, USER, [ROLE_A, ROLE_B]),
      ).rejects.toBeInstanceOf(NotFoundError);
      expect(f.userRoles.delete).not.toHaveBeenCalled();
    });
  });

  describe('assignUserRole', () => {
    it('locks, inserts the user role, bumps and audits after commit', async () => {
      const f = setup();
      await f.service.assignUserRole(USER);
      expect(events).toEqual(['begin', 'lock', 'insert', 'bump', 'commit']);
      expect(f.qb.values).toHaveBeenCalledWith({
        userId: USER,
        roleId: USER_ROLE_ID,
      });
      expect(f.qb.orIgnore).toHaveBeenCalled();
      expect(f.audit.policyVersionChanged).not.toHaveBeenCalled();
      onCommit.forEach((cb) => cb());
      expect(f.audit.policyVersionChanged).toHaveBeenCalledWith(
        6,
        'default_role',
      );
    });

    it('assignUserRole is idempotent', async () => {
      const f = setup({ inserted: false });
      await f.service.assignUserRole(USER);
      expect(f.state.bump).not.toHaveBeenCalled();
      expect(onCommit).toHaveLength(0);
    });

    it('assignUserRole without a user role warns and does not throw', async () => {
      const f = setup({ userRole: false });
      await expect(f.service.assignUserRole(USER)).resolves.toBeUndefined();
      expect(f.audit.defaultRoleMissing).toHaveBeenCalledWith(USER);
      expect(f.qb.execute).not.toHaveBeenCalled();
      expect(f.state.bump).not.toHaveBeenCalled();
    });
  });
});
