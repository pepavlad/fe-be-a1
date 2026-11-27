import { In } from 'typeorm';

import { PermissionsService } from '@/modules/rbac/permissions.service';
import {
  ActionInUseError,
  InUseError,
  NameTakenError,
  NotFoundError,
} from '@/modules/rbac/rbac.errors';

const ACTOR = 'actor-1';
const ID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const NOW = new Date('2026-11-27T00:00:00Z');

const dbError = (code: string) =>
  Object.assign(new Error(`pg ${code}`), { driverError: { code } });

const dto = (actions: string[], name = 'docs') => ({ name, actions });

function setup(current: string[] = ['read', 'write']) {
  const row = {
    id: ID,
    name: 'docs',
    description: null,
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
  const permissions = {
    find: jest.fn().mockResolvedValue([row]),
    findOneBy: jest.fn().mockImplementation(() => Promise.resolve({ ...row })),
    create: jest.fn((input: object) => input),
    save: jest.fn((input: object) =>
      Promise.resolve({ ...row, ...input, extra: 'internal' }),
    ),
    delete: jest.fn().mockResolvedValue({ affected: 1 }),
  };
  const permissionActions = {
    find: jest
      .fn()
      .mockResolvedValue(current.map((name) => ({ permissionId: ID, name }))),
    findBy: jest
      .fn()
      .mockResolvedValue(current.map((name) => ({ permissionId: ID, name }))),
    insert: jest.fn().mockResolvedValue(undefined),
    delete: jest.fn().mockResolvedValue({ affected: 1 }),
  };
  const grants = {
    existsBy: jest.fn().mockResolvedValue(false),
    findBy: jest.fn().mockResolvedValue([]),
  };
  const grantActions = { existsBy: jest.fn().mockResolvedValue(false) };
  const service = new PermissionsService(
    writer as never,
    permissions as never,
    permissionActions as never,
    grants as never,
    grantActions as never,
  );
  return {
    service,
    writer,
    permissions,
    permissionActions,
    grants,
    grantActions,
  };
}

describe('PermissionsService', () => {
  it('create returns only permission fields with sorted actions', async () => {
    const { service, writer, permissionActions } = setup();
    const view = await service.create(ACTOR, dto(['write', 'read']));
    expect(Object.keys(view).sort()).toEqual([
      'actions',
      'createdAt',
      'description',
      'id',
      'name',
      'updatedAt',
    ]);
    expect(view.actions).toEqual(['read', 'write']);
    expect(permissionActions.insert).toHaveBeenCalledTimes(1);
    expect(writer.mutate).toHaveBeenCalledWith(
      {
        actorUserId: ACTOR,
        operation: 'permission.create',
        entityType: 'permission',
      },
      expect.any(Function),
    );
  });

  it('create maps 23505 to NameTakenError', async () => {
    const { service, permissions } = setup();
    permissions.save.mockRejectedValueOnce(dbError('23505'));
    await expect(service.create(ACTOR, dto(['read']))).rejects.toBeInstanceOf(
      NameTakenError,
    );
  });

  it('replace of a missing id → NotFoundError', async () => {
    const { service, permissions } = setup();
    permissions.findOneBy.mockResolvedValueOnce(null);
    await expect(
      service.replace(ACTOR, ID, dto(['read'])),
    ).rejects.toBeInstanceOf(NotFoundError);
  });

  it('replace refuses to drop an action used by an explicit grant', async () => {
    const { service, grants, grantActions, permissionActions } = setup();
    grants.findBy.mockResolvedValueOnce([{ id: 'g1' }]);
    grantActions.existsBy.mockResolvedValueOnce(true);
    await expect(
      service.replace(ACTOR, ID, dto(['write'])),
    ).rejects.toBeInstanceOf(ActionInUseError);
    expect(permissionActions.delete).not.toHaveBeenCalled();
    expect(permissionActions.insert).not.toHaveBeenCalled();
  });

  it("replace scopes the in-use check to this permission's grants and removed actions", async () => {
    const { service, grants, grantActions } = setup();
    grants.findBy.mockResolvedValueOnce([{ id: 'g1' }, { id: 'g2' }]);
    await service.replace(ACTOR, ID, dto(['write']));
    expect(grants.findBy).toHaveBeenCalledWith({ permissionId: ID });
    expect(grantActions.existsBy).toHaveBeenCalledWith({
      grantId: In(['g1', 'g2']),
      action: In(['read']),
    });
  });

  it('replace drops an action that only all-actions grants cover', async () => {
    const { service, grants, permissionActions } = setup();
    grants.findBy.mockResolvedValueOnce([{ id: 'g1' }]);
    const view = await service.replace(ACTOR, ID, dto(['write', 'export']));
    expect(permissionActions.delete).toHaveBeenCalledTimes(1);
    expect(permissionActions.insert).toHaveBeenCalledWith([
      { permissionId: ID, name: 'export' },
    ]);
    expect(view.actions).toEqual(['export', 'write']);
  });

  it('replace without removals does not look at grants', async () => {
    const { service, grants, permissionActions } = setup();
    await service.replace(ACTOR, ID, dto(['read', 'write']));
    expect(grants.findBy).not.toHaveBeenCalled();
    expect(permissionActions.delete).not.toHaveBeenCalled();
    expect(permissionActions.insert).not.toHaveBeenCalled();
  });

  it('replace maps 23505 to NameTakenError', async () => {
    const { service, permissions } = setup();
    permissions.save.mockRejectedValueOnce(dbError('23505'));
    await expect(
      service.replace(ACTOR, ID, dto(['read', 'write'], 'rbac')),
    ).rejects.toBeInstanceOf(NameTakenError);
  });

  it('remove of a missing id → NotFoundError', async () => {
    const { service, permissions } = setup();
    permissions.findOneBy.mockResolvedValueOnce(null);
    await expect(service.remove(ACTOR, ID)).rejects.toBeInstanceOf(
      NotFoundError,
    );
  });

  it('remove of a permission with grants → InUseError', async () => {
    const { service, permissions, grants } = setup();
    grants.existsBy.mockResolvedValueOnce(true);
    await expect(service.remove(ACTOR, ID)).rejects.toBeInstanceOf(InUseError);
    expect(permissions.delete).not.toHaveBeenCalled();
  });

  it.each(['23001', '23503'])(
    'remove maps a %s foreign key error to InUseError',
    async (code) => {
      const { service, permissions } = setup();
      permissions.delete.mockRejectedValueOnce(dbError(code));
      await expect(service.remove(ACTOR, ID)).rejects.toBeInstanceOf(
        InUseError,
      );
    },
  );

  it('remove deletes an unused permission through the writer', async () => {
    const { service, permissions, writer } = setup();
    await expect(service.remove(ACTOR, ID)).resolves.toBeUndefined();
    expect(permissions.delete).toHaveBeenCalledWith({ id: ID });
    expect(writer.mutate).toHaveBeenCalledWith(
      {
        actorUserId: ACTOR,
        operation: 'permission.delete',
        entityType: 'permission',
      },
      expect.any(Function),
    );
  });

  it('list returns views ordered by name with sorted actions', async () => {
    const { service, permissions, permissionActions } = setup([
      'write',
      'read',
    ]);
    const [view] = await service.list();
    expect(view.actions).toEqual(['read', 'write']);
    expect(permissions.find).toHaveBeenCalledWith({ order: { name: 'ASC' } });
    expect(permissionActions.find).toHaveBeenCalled();
  });
});
