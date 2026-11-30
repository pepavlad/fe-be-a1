import { toSafeProfile } from '@/modules/users/utils/safe-profile';
import { UserProfileRow, UserStatus } from '@/modules/users/users.types';

const row = (over: Partial<UserProfileRow> = {}): UserProfileRow => ({
  id: 'u1',
  email: 'a@b.c',
  displayName: 'x',
  photoKey: 'k/1',
  status: UserStatus.Active,
  createdAt: new Date('2026-01-02T03:04:05.000Z'),
  updatedAt: new Date('2026-02-02T03:04:05.000Z'),
  ...over,
});
const BASE = 'https://api.example.test/';

describe('toSafeProfile', () => {
  it('has exactly the 7 keys', () => {
    expect(Object.keys(toSafeProfile(row(), BASE)).sort()).toEqual(
      [
        'createdAt',
        'displayName',
        'email',
        'id',
        'photoUrl',
        'status',
        'updatedAt',
      ].sort(),
    );
  });

  it('builds the photo url with the trailing slash trimmed', () => {
    expect(toSafeProfile(row(), BASE).photoUrl).toBe(
      'https://api.example.test/users/u1/photo',
    );
  });

  it('photoUrl is null without a key', () => {
    expect(toSafeProfile(row({ photoKey: null }), BASE).photoUrl).toBeNull();
  });

  it.each([UserStatus.Deleting, UserStatus.Deleted])(
    'photoUrl is null for %s',
    (status) => {
      expect(toSafeProfile(row({ status }), BASE).photoUrl).toBeNull();
    },
  );

  it.each([UserStatus.Pending, UserStatus.Blocked, UserStatus.Active])(
    'photoUrl is set for %s',
    (status) => {
      expect(toSafeProfile(row({ status }), BASE).photoUrl).not.toBeNull();
    },
  );

  it('formats dates as ISO and passes displayName unchanged', () => {
    const p = toSafeProfile(row({ displayName: '  x ' }), BASE);
    expect(p.createdAt).toBe('2026-01-02T03:04:05.000Z');
    expect(p.updatedAt).toBe('2026-02-02T03:04:05.000Z');
    expect(p.displayName).toBe('  x ');
  });
});
