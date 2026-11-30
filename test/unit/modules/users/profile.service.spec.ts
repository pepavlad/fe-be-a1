import { Readable } from 'stream';

import { ConfigService } from '@/core/config/config.service';
import { ObjectStorage } from '@/core/object-storage/object-storage';
import { ProfileService } from '@/modules/users/profile.service';
import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';

describe('ProfileService', () => {
  let users: { findProfileById: jest.Mock; findPhotoById: jest.Mock };
  let storage: { read: jest.Mock; delete: jest.Mock };
  let service: ProfileService;

  beforeEach(() => {
    users = { findProfileById: jest.fn(), findPhotoById: jest.fn() };
    storage = { read: jest.fn(), delete: jest.fn() };
    const config = {
      get: jest.fn().mockReturnValue('https://api.example.test/'),
    };
    service = new ProfileService(
      users as unknown as UsersService,
      storage as unknown as ObjectStorage,
      config as unknown as ConfigService,
    );
  });

  describe('getProfile', () => {
    it('returns null when the row is missing', async () => {
      users.findProfileById.mockResolvedValue(null);
      await expect(service.getProfile('u')).resolves.toBeNull();
    });

    it('propagates a database rejection', async () => {
      users.findProfileById.mockRejectedValue(new Error('db'));
      await expect(service.getProfile('u')).rejects.toThrow('db');
    });

    it('maps the row to a safe profile', async () => {
      users.findProfileById.mockResolvedValue({
        id: 'u',
        email: 'a@b.c',
        displayName: null,
        photoKey: 'k',
        status: UserStatus.Active,
        createdAt: new Date(0),
        updatedAt: new Date(0),
      });
      const p = await service.getProfile('u');
      expect(p?.photoUrl).toBe('https://api.example.test/users/u/photo');
    });
  });

  describe('openPhoto', () => {
    it.each([UserStatus.Deleting, UserStatus.Deleted])(
      'hidden statuses never touch storage (%s)',
      async (status) => {
        users.findPhotoById.mockResolvedValue({
          id: 'u',
          status,
          photoKey: 'k',
        });
        await expect(service.openPhoto('u')).resolves.toEqual({
          kind: 'not_found',
        });
        expect(storage.read).not.toHaveBeenCalled();
      },
    );

    it('no row or null key is not_found without storage', async () => {
      users.findPhotoById.mockResolvedValueOnce(null);
      await expect(service.openPhoto('u')).resolves.toEqual({
        kind: 'not_found',
      });
      users.findPhotoById.mockResolvedValueOnce({
        id: 'u',
        status: UserStatus.Active,
        photoKey: null,
      });
      await expect(service.openPhoto('u')).resolves.toEqual({
        kind: 'not_found',
      });
      expect(storage.read).not.toHaveBeenCalled();
    });

    it('storage not_found is inconsistent', async () => {
      users.findPhotoById.mockResolvedValue({
        id: 'u',
        status: UserStatus.Active,
        photoKey: 'k',
      });
      storage.read.mockResolvedValue({ kind: 'not_found' });
      await expect(service.openPhoto('u')).resolves.toEqual({
        kind: 'inconsistent',
      });
      expect(storage.read).toHaveBeenCalledWith('k');
    });

    it('storage unavailable passes errorName', async () => {
      users.findPhotoById.mockResolvedValue({
        id: 'u',
        status: UserStatus.Active,
        photoKey: 'k',
      });
      storage.read.mockResolvedValue({ kind: 'unavailable', errorName: 'E' });
      await expect(service.openPhoto('u')).resolves.toEqual({
        kind: 'unavailable',
        errorName: 'E',
      });
    });

    it('found passes the stream through', async () => {
      const body = Readable.from(['x']);
      users.findPhotoById.mockResolvedValue({
        id: 'u',
        status: UserStatus.Pending,
        photoKey: 'k',
      });
      storage.read.mockResolvedValue({ kind: 'found', body });
      await expect(service.openPhoto('u')).resolves.toEqual({
        kind: 'found',
        body,
      });
    });
  });
});
