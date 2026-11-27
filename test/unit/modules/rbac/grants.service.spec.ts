import { GrantsService } from '@/modules/rbac/grants.service';
import {
  GrantExistsError,
  NotFoundError,
  UnknownActionError,
} from '@/modules/rbac/rbac.errors';

const ACTOR = 'actor-1';
const GRANT_ID = '1f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b01';
const ROLE = '2f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b02';
const PERM = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b03';
const NOW = new Date('2026-11-27T00:00:00Z');

const dbError = (code: string) =>
  Object.assign(new Error(`pg ${code}`), { driverError: { code } });

function setup(opts: { roleExists?: boolean; permExists?: boolean } = {}) {
  const row = {
    id: GRANT_ID,
    roleId: ROLE,
    permissionId: PERM,
    allActions: true,
    createdAt: NOW,
    updatedAt: NOW,
  };
  const writer = {
    mutate: jest.fn(
      async (
        _ctx: unknown,
        change: () => Promise<{ result: unknown; entityId: string }>,
      ) => (await change()).result,
    ),
  };
  const grants = {
    find: jest.fn().mockResolvedValue([row]),
    findOneBy: jest.fn().mockResolvedValue(null),
    create: jest.fn((input: object) => input),
    save: jest.fn((input: object) =>
      Promise.resolve({ ...row, ...input, extra: 'internal' }),
    ),
    delete: jest.fn().mockResolvedValue({ affected: 1 }),
  };
  const grantActions = {
    find: jest.fn().mockResolvedValue([]),
    insert: jest.fn().mockResolvedValue(undefined),
    delete: jest.fn().mockResolvedValue({ affected: 1 }),
  };
  const roles = {
    existsBy: jest.fn().mockResolvedValue(opts.roleExists ?? true),
  };
  const permissions = {
    existsBy: jest.fn().mockResolvedValue(opts.permExists ?? true),
  };
  const permissionActions = {
    findBy: jest
      .fn()
      .mockResolvedValue(
        ['read', 'write'].map((name) => ({ permissionId: PERM, name })),
      ),
  };
  const service = new GrantsService(
    writer as never,
    grants as never,
    grantActions as never,
    roles as never,
    permissions as never,
    permissionActions as never,
  );
  return {
    service,
    writer,
    grants,
    grantActions,
    roles,
    permissionActions,
    row,
  };
}

const input = (actions?: string[]) => ({
  roleId: ROLE,
  permissionId: PERM,
  actions,
});

describe('GrantsService', () => {
  it('create without actions is all-actions and returns only view fields', async () => {
    const { service, grantActions } = setup();
    const view = await service.create(ACTOR, input());
    expect(Object.keys(view).sort()).toEqual([
      'actions',
      'allActions',
      'createdAt',
      'id',
      'permissionId',
      'roleId',
      'updatedAt',
    ]);
    expect(view).toMatchObject({ allActions: true, actions: [] });
    expect(grantActions.insert).not.toHaveBeenCalled();
  });

  it('empty actions behave like absent', async () => {
    const { service, grants } = setup();
    const view = await service.create(ACTOR, input([]));
    expect(view).toMatchObject({ allActions: true, actions: [] });
    expect(grants.create).toHaveBeenCalledWith(
      expect.objectContaining({ allActions: true }),
    );
  });

  it('explicit actions are stored and returned sorted', async () => {
    const { service, grantActions } = setup();
    const view = await service.create(ACTOR, input(['write', 'read']));
    expect(view).toMatchObject({
      allActions: false,
      actions: ['read', 'write'],
    });
    expect(grantActions.insert).toHaveBeenCalledTimes(1);
  });

  it('unknown role or permission → NotFoundError, nothing saved', async () => {
    for (const o of [{ roleExists: false }, { permExists: false }]) {
      const { service, grants } = setup(o);
      await expect(service.create(ACTOR, input())).rejects.toBeInstanceOf(
        NotFoundError,
      );
      expect(grants.save).not.toHaveBeenCalled();
    }
  });

  it('an action outside the permission → UnknownActionError', async () => {
    const { service, grants } = setup();
    await expect(
      service.create(ACTOR, input(['read', 'delete'])),
    ).rejects.toBeInstanceOf(UnknownActionError);
    expect(grants.save).not.toHaveBeenCalled();
  });

  it('existing grant for the pair → GrantExistsError (pre-check)', async () => {
    const { service, grants } = setup();
    grants.findOneBy.mockResolvedValue({ id: 'other' });
    await expect(service.create(ACTOR, input())).rejects.toBeInstanceOf(
      GrantExistsError,
    );
    expect(grants.save).not.toHaveBeenCalled();
  });

  it('a unique violation on save → GrantExistsError', async () => {
    const { service, grants } = setup();
    grants.save.mockRejectedValue(dbError('23505'));
    await expect(service.create(ACTOR, input())).rejects.toBeInstanceOf(
      GrantExistsError,
    );
  });

  it('list returns views with sorted actions', async () => {
    const { service, grants, grantActions } = setup();
    grants.find.mockResolvedValue([
      {
        id: GRANT_ID,
        roleId: ROLE,
        permissionId: PERM,
        allActions: false,
        createdAt: NOW,
        updatedAt: NOW,
      },
    ]);
    grantActions.find.mockResolvedValue([
      { grantId: GRANT_ID, action: 'write' },
      { grantId: GRANT_ID, action: 'read' },
    ]);
    expect(await service.list()).toEqual([
      expect.objectContaining({
        allActions: false,
        actions: ['read', 'write'],
      }),
    ]);
  });

  describe('replace', () => {
    it('unknown grant → NotFoundError', async () => {
      const { service, grants } = setup();
      grants.findOneBy.mockResolvedValue(null);
      await expect(
        service.replace(ACTOR, GRANT_ID, input()),
      ).rejects.toBeInstanceOf(NotFoundError);
    });

    it('rewrites the action rows and flips allActions', async () => {
      const { service, grants, grantActions, permissionActions, row } = setup();
      // 1st lookup: the grant by id; 2nd: the pair (same grant).
      grants.findOneBy.mockResolvedValue({ ...row });
      const view = await service.replace(ACTOR, GRANT_ID, input(['read']));
      expect(view).toMatchObject({ allActions: false, actions: ['read'] });
      expect(permissionActions.findBy).toHaveBeenCalledWith({
        permissionId: PERM,
      });
      expect(grantActions.delete).toHaveBeenCalledWith({ grantId: GRANT_ID });
      expect(grantActions.insert).toHaveBeenCalledTimes(1);
    });

    it('moving onto a pair another grant holds → GrantExistsError', async () => {
      const { service, grants, row } = setup();
      grants.findOneBy
        .mockResolvedValueOnce({ ...row })
        .mockResolvedValueOnce({ id: 'other' });
      await expect(
        service.replace(ACTOR, GRANT_ID, input()),
      ).rejects.toBeInstanceOf(GrantExistsError);
    });
  });

  it('remove: unknown → NotFoundError, known → deleted', async () => {
    const { service, grants, row } = setup();
    await expect(service.remove(ACTOR, GRANT_ID)).rejects.toBeInstanceOf(
      NotFoundError,
    );
    grants.findOneBy.mockResolvedValue({ ...row });
    await service.remove(ACTOR, GRANT_ID);
    expect(grants.delete).toHaveBeenCalledWith({ id: GRANT_ID });
  });
});
