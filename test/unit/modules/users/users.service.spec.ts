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
    create: jest.fn((input: object) => ({ ...input })),
    save: jest.fn((e: object) => Promise.resolve({ id: 'user-1', ...e })),
    update: jest.fn().mockResolvedValue(undefined),
  };
  const hasher = { hash: jest.fn(), verify: jest.fn() };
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

    it.each([['findByEmail'], ['findById']] as const)(
      '%s returns null when nothing matches',
      async (method) => {
        const { repo, service } = createService();
        repo.findOneBy.mockResolvedValue(null);

        await expect(service[method]('nobody')).resolves.toBeNull();
      },
    );
  });

  describe('verifyPassword', () => {
    it('checks the stored hash against the plain password and says yes', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(entity());
      hasher.verify.mockResolvedValue(true);

      await expect(service.verifyPassword('a@b.co', ' pw1 ')).resolves.toBe(
        true,
      );

      expect(repo.findOneBy).toHaveBeenCalledWith({ email: 'a@b.co' });
      expect(hasher.verify).toHaveBeenCalledWith('$2b$12$secret-hash', ' pw1 ');
    });

    it('says no for a wrong password', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(entity());
      hasher.verify.mockResolvedValue(false);

      await expect(service.verifyPassword('a@b.co', 'nope')).resolves.toBe(
        false,
      );
    });

    it('says no for an unknown email without touching the hasher', async () => {
      const { repo, hasher, service } = createService();
      repo.findOneBy.mockResolvedValue(null);

      await expect(service.verifyPassword('x@y.co', 'pw')).resolves.toBe(false);

      expect(hasher.verify).not.toHaveBeenCalled();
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
});
