import { RolesService } from '@/modules/rbac/roles.service';
import {
  InUseError,
  NameTakenError,
  NotFoundError,
} from '@/modules/rbac/rbac.errors';

const ACTOR = 'actor-1';
const ID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const NOW = new Date('2026-11-27T00:00:00Z');

const dbError = (code: string) =>
  Object.assign(new Error(`pg ${code}`), { driverError: { code } });

function setup() {
  const row = {
    id: ID,
    name: 'editor',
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
  const roles = {
    find: jest.fn().mockResolvedValue([row]),
    findOneBy: jest.fn().mockResolvedValue({ ...row }),
    create: jest.fn((input: object) => input),
    save: jest.fn((input: object) =>
      Promise.resolve({ ...row, ...input, extra: 'internal' }),
    ),
    delete: jest.fn().mockResolvedValue({ affected: 1 }),
  };
  const grants = { existsBy: jest.fn().mockResolvedValue(false) };
  const userRoles = { existsBy: jest.fn().mockResolvedValue(false) };
  const service = new RolesService(
    writer as never,
    roles as never,
    grants as never,
    userRoles as never,
  );
  return { service, writer, roles, grants, userRoles, row };
}

describe('RolesService', () => {
  it('create returns only the role fields, through the writer', async () => {
    const { service, writer } = setup();
    const view = await service.create(ACTOR, { name: 'editor' });
    expect(Object.keys(view).sort()).toEqual([
      'createdAt',
      'description',
      'id',
      'name',
      'updatedAt',
    ]);
    expect(view.description).toBeNull();
    expect(writer.mutate).toHaveBeenCalledWith(
      { actorUserId: ACTOR, operation: 'role.create', entityType: 'role' },
      expect.any(Function),
    );
  });

  it('create maps 23505 to NameTakenError', async () => {
    const { service, roles } = setup();
    roles.save.mockRejectedValueOnce(dbError('23505'));
    await expect(
      service.create(ACTOR, { name: 'editor' }),
    ).rejects.toBeInstanceOf(NameTakenError);
  });

  it('create rethrows other database errors', async () => {
    const { service, roles } = setup();
    const err = dbError('08006');
    roles.save.mockRejectedValueOnce(err);
    await expect(service.create(ACTOR, { name: 'editor' })).rejects.toBe(err);
  });

  it('replace of a missing id → NotFoundError', async () => {
    const { service, roles } = setup();
    roles.findOneBy.mockResolvedValueOnce(null);
    await expect(
      service.replace(ACTOR, ID, { name: 'editor' }),
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(roles.save).not.toHaveBeenCalled();
  });

  it('replace sets both fields, a missing description becomes null', async () => {
    const { service, roles } = setup();
    roles.findOneBy.mockResolvedValueOnce({
      id: ID,
      name: 'old',
      description: 'old text',
    });
    await service.replace(ACTOR, ID, { name: 'new' });
    expect(roles.save).toHaveBeenCalledWith(
      expect.objectContaining({ id: ID, name: 'new', description: null }),
    );
  });

  it('replace maps 23505 to NameTakenError', async () => {
    const { service, roles } = setup();
    roles.save.mockRejectedValueOnce(dbError('23505'));
    await expect(
      service.replace(ACTOR, ID, { name: 'admin' }),
    ).rejects.toBeInstanceOf(NameTakenError);
  });

  it('remove of a missing id → NotFoundError', async () => {
    const { service, roles } = setup();
    roles.findOneBy.mockResolvedValueOnce(null);
    await expect(service.remove(ACTOR, ID)).rejects.toBeInstanceOf(
      NotFoundError,
    );
  });

  it('remove of a role with users → InUseError', async () => {
    const { service, roles, userRoles } = setup();
    userRoles.existsBy.mockResolvedValueOnce(true);
    await expect(service.remove(ACTOR, ID)).rejects.toBeInstanceOf(InUseError);
    expect(roles.delete).not.toHaveBeenCalled();
  });

  it('remove of a role with grants → InUseError', async () => {
    const { service, roles, grants } = setup();
    grants.existsBy.mockResolvedValueOnce(true);
    await expect(service.remove(ACTOR, ID)).rejects.toBeInstanceOf(InUseError);
    expect(roles.delete).not.toHaveBeenCalled();
  });

  it.each(['23001', '23503'])(
    'remove maps a %s foreign key error to InUseError',
    async (code) => {
      const { service, roles } = setup();
      roles.delete.mockRejectedValueOnce(dbError(code));
      await expect(service.remove(ACTOR, ID)).rejects.toBeInstanceOf(
        InUseError,
      );
    },
  );

  it('remove deletes an unused role through the writer', async () => {
    const { service, roles, writer } = setup();
    await expect(service.remove(ACTOR, ID)).resolves.toBeUndefined();
    expect(roles.delete).toHaveBeenCalledWith({ id: ID });
    expect(writer.mutate).toHaveBeenCalledWith(
      { actorUserId: ACTOR, operation: 'role.delete', entityType: 'role' },
      expect.any(Function),
    );
  });

  it('list returns views ordered by name', async () => {
    const { service, roles, row } = setup();
    roles.find.mockResolvedValueOnce([{ ...row, extra: 'internal' }]);
    await expect(service.list()).resolves.toEqual([row]);
    expect(roles.find).toHaveBeenCalledWith({ order: { name: 'ASC' } });
  });
});
