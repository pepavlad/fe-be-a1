import { UserEmailTakenError } from '@/modules/users/users.errors';
import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';

const NOW = new Date('2026-10-27T10:00:00.000Z');

function entity(overrides: Record<string, unknown> = {}) {
  return {
    id: 'user-1',
    email: 'a@b.co',
    passwordHash: '$2b$12$secret-hash',
    status: UserStatus.Active,
    createdAt: NOW,
    activatedAt: NOW,
    ...overrides,
  };
}

function createService() {
  const repo = {
    existsBy: jest.fn(),
    findOneBy: jest.fn(),
    findOne: jest.fn(),
    find: jest.fn(),
    create: jest.fn((input: object) => ({ ...input })),
    save: jest.fn((e: object) => Promise.resolve({ id: 'user-1', ...e })),
    update: jest.fn().mockResolvedValue(undefined),
  };
  const hasher = {
    hash: jest.fn(),
    verify: jest.fn(),
    verifyDummy: jest.fn().mockResolvedValue(false),
  };
  return {
    repo,
    hasher,
    service: new UsersService(repo as never, hasher as never),
  };
}

describe('UsersService', () => {
  describe('existsByEmail', () => {
    it('is true when a user with that email exists, whatever its status', async () => {
      const { repo, service } = createService();
      repo.existsBy.mockResolvedValue(true);

      await expect(service.existsByEmail('a@b.co')).resolves.toBe(true);

      expect(repo.existsBy).toHaveBeenCalledWith({ email: 'a@b.co' });
    });

    it('is false otherwise', async () => {
      const { repo, service } = createService();
      repo.existsBy.mockResolvedValue(false);

      await expect(service.existsByEmail('x@y.co')).resolves.toBe(false);
    });
  });

  describe('create', () => {
    const input = {
      email: 'a@b.co',
      passwordHash: '$2b$12$secret-hash',
      status: UserStatus.Pending,
      activatedAt: null,
    };

    it('saves the user and returns a record without the password hash', async () => {
      const { repo, service } = createService();

      const record = await service.create(input);

      expect(repo.save).toHaveBeenCalledWith(
        expect.objectContaining({
          email: 'a@b.co',
          passwordHash: '$2b$12$secret-hash',
          status: 'pending',
          activatedAt: null,
        }),
      );
      expect(record).toEqual({
        id: 'user-1',
        email: 'a@b.co',
        status: 'pending',
        activatedAt: null,
      });
      expect(JSON.stringify(record)).not.toContain('secret-hash');
    });

    it('translates a Postgres unique violation into UserEmailTakenError', async () => {
      const { repo, service } = createService();
      repo.save.mockRejectedValue(
        Object.assign(new Error('duplicate key'), {
          driverError: { code: '23505' },
        }),
      );

      await expect(service.create(input)).rejects.toBeInstanceOf(
        UserEmailTakenError,
      );
    });

    it('rethrows any other database error untouched', async () => {
      const { repo, service } = createService();
      const boom = new Error('connection lost');
      repo.save.mockRejectedValue(boom);

      await expect(service.create(input)).rejects.toBe(boom);
    });
  });

  describe('lookups', () => {
    it('findByEmail maps to a record without the password hash', async () => {
      const { repo, service } = createService();
      repo.findOneBy.mockResolvedValue(entity());

      const record = await service.findByEmail('a@b.co');

      expect(repo.findOneBy).toHaveBeenCalledWith({ email: 'a@b.co' });
      expect(record).toEqual({
        id: 'user-1',
        email: 'a@b.co',
        status: 'active',
        activatedAt: NOW,
      });
    });

    it('findById maps to a record', async () => {
      const { repo, service } = createService();
      repo.findOneBy.mockResolvedValue(entity({ status: UserStatus.Pending }));

      const record = await service.findById('user-1');

      expect(repo.findOneBy).toHaveBeenCalledWith({ id: 'user-1' });
      expect(record?.status).toBe('pending');
    });

    it('findStatusById selects only id and status', async () => {
      const { repo, service } = createService();
      repo.findOne.mockResolvedValue({
        id: 'user-1',
        status: UserStatus.Blocked,
      });

      await expect(service.findStatusById('user-1')).resolves.toEqual({
        id: 'user-1',
        status: 'blocked',
      });
      expect(repo.findOne).toHaveBeenCalledWith({
        where: { id: 'user-1' },
        select: { id: true, status: true },
      });
    });

    it('findStatusById returns null when nothing matches', async () => {
      const { repo, service } = createService();
      repo.findOne.mockResolvedValue(null);
      await expect(service.findStatusById('x')).resolves.toBeNull();
    });

    it.each([['findByEmail'], ['findById']] as const)(
      '%s returns null when nothing matches',
      async (method) => {
        const { repo, service } = createService();
        repo.findOneBy.mockResolvedValue(null);

        await expect(service[method]('nobody')).resolves.toBeNull();
      },
    );
  });

  describe('verifyCredentials', () => {
    it('returns the record for a matching password', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(entity());
      hasher.verify.mockResolvedValue(true);

      const result = await service.verifyCredentials('a@b.co', ' pw1 ');

      expect(result).toEqual({
        id: 'user-1',
        email: 'a@b.co',
        status: UserStatus.Active,
        activatedAt: NOW,
      });
      expect(result).not.toHaveProperty('passwordHash');
      expect(repo.findOneBy).toHaveBeenCalledWith({ email: 'a@b.co' });
      expect(hasher.verify).toHaveBeenCalledWith('$2b$12$secret-hash', ' pw1 ');
    });

    it('returns the record for a blocked user too', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(entity({ status: UserStatus.Blocked }));
      hasher.verify.mockResolvedValue(true);

      await expect(
        service.verifyCredentials('a@b.co', 'pw'),
      ).resolves.toMatchObject({ status: UserStatus.Blocked });
    });

    it('returns null for a wrong password', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(entity());
      hasher.verify.mockResolvedValue(false);

      await expect(
        service.verifyCredentials('a@b.co', 'nope'),
      ).resolves.toBeNull();
    });

    it('runs the dummy compare for an unknown email', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(null);

      await expect(
        service.verifyCredentials('x@y.co', 'pw'),
      ).resolves.toBeNull();

      expect(hasher.verifyDummy).toHaveBeenCalledWith('pw');
      expect(hasher.verify).not.toHaveBeenCalled();
    });

    it('treats a password over 72 UTF-8 bytes as wrong', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(entity());
      const long = 'я'.repeat(37); // 74 bytes

      await expect(
        service.verifyCredentials('a@b.co', long),
      ).resolves.toBeNull();

      expect(hasher.verifyDummy).toHaveBeenCalledWith(long);
      expect(hasher.verify).not.toHaveBeenCalled();
    });
  });

  describe('findByIdForUpdate', () => {
    it('locks the row', async () => {
      const { repo, service } = createService();
      repo.findOne.mockResolvedValue(entity());

      await expect(service.findByIdForUpdate('u1')).resolves.toMatchObject({
        id: 'user-1',
      });

      expect(repo.findOne).toHaveBeenCalledWith({
        where: { id: 'u1' },
        lock: { mode: 'pessimistic_write' },
      });
    });

    it('returns null when there is no such user', async () => {
      const { repo, service } = createService();
      repo.findOne.mockResolvedValue(null);

      await expect(service.findByIdForUpdate('u1')).resolves.toBeNull();
    });
  });

  describe('activate', () => {
    it('sets status active and the activation time', async () => {
      const { repo, service } = createService();

      await service.activate('user-1', NOW);

      expect(repo.update).toHaveBeenCalledWith('user-1', {
        status: 'active',
        activatedAt: NOW,
      });
    });
  });

  describe('listActiveIds', () => {
    it("returns only active users' ids", async () => {
      const { repo, service } = createService();
      repo.find.mockResolvedValue([{ id: 'u1' }, { id: 'u2' }]);

      await expect(service.listActiveIds()).resolves.toEqual(['u1', 'u2']);

      expect(repo.find).toHaveBeenCalledWith({
        select: { id: true },
        where: { status: UserStatus.Active },
      });
    });
  });

  describe('profile reads', () => {
    const ID = '0b9f3c1e-6d4a-4f1b-9a52-3c7e8d2f1a40';
    const profileSelect = {
      id: true,
      email: true,
      displayName: true,
      photoKey: true,
      status: true,
      createdAt: true,
      updatedAt: true,
    };

    it('findProfileById selects only the safe-profile columns', async () => {
      const { repo, service } = createService();
      repo.findOne.mockResolvedValue(
        entity({
          id: ID,
          displayName: 'Ann',
          photoKey: 'k/1',
          updatedAt: NOW,
        }),
      );

      const row = await service.findProfileById(ID);

      expect(repo.findOne).toHaveBeenCalledWith({
        where: { id: ID },
        select: profileSelect,
      });
      expect(row).toEqual({
        id: ID,
        email: 'a@b.co',
        displayName: 'Ann',
        photoKey: 'k/1',
        status: UserStatus.Active,
        createdAt: NOW,
        updatedAt: NOW,
      });
    });

    it('findPhotoById selects only id, status, photoKey', async () => {
      const { repo, service } = createService();
      repo.findOne.mockResolvedValue(entity({ id: ID, photoKey: 'k/1' }));

      const row = await service.findPhotoById(ID);

      expect(repo.findOne).toHaveBeenCalledWith({
        where: { id: ID },
        select: { id: true, status: true, photoKey: true },
      });
      expect(row).toEqual({
        id: ID,
        status: UserStatus.Active,
        photoKey: 'k/1',
      });
    });

    it.each(['abc', 'a'.repeat(128)])(
      'returns null for non-uuid %s without querying',
      async (id) => {
        const { repo, service } = createService();

        await expect(service.findProfileById(id)).resolves.toBeNull();
        await expect(service.findPhotoById(id)).resolves.toBeNull();

        expect(repo.findOne).not.toHaveBeenCalled();
      },
    );

    it('returns null when no row', async () => {
      const { repo, service } = createService();
      repo.findOne.mockResolvedValue(null);

      await expect(service.findProfileById(ID)).resolves.toBeNull();
      await expect(service.findPhotoById(ID)).resolves.toBeNull();
    });

    it('findById and toRecord never expose photoKey or displayName', async () => {
      const { repo, service } = createService();
      repo.findOneBy.mockResolvedValue(
        entity({ displayName: 'Ann', photoKey: 'k/1', updatedAt: NOW }),
      );

      const record = await service.findById('user-1');

      expect(Object.keys(record!).sort()).toEqual([
        'activatedAt',
        'email',
        'id',
        'status',
      ]);
    });
  });
});
