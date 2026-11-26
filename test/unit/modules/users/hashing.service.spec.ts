import * as bcrypt from 'bcrypt';

jest.mock('bcrypt', () => {
  const actual = jest.requireActual<typeof import('bcrypt')>('bcrypt');
  const compare = jest.fn(
    (...args: Parameters<typeof actual.compare>): Promise<boolean> =>
      actual.compare(...args),
  );
  return { ...actual, compare };
});

import { HashingService } from '@/modules/users/hashing.service';

describe('HashingService', () => {
  const hasher = new HashingService();

  it('produces a bcrypt hash with cost 12 that differs from the plain password', async () => {
    const hash = await hasher.hash('abcdefg1');

    expect(hash).not.toContain('abcdefg1');
    expect(hash.startsWith('$2b$12$')).toBe(true);
  });

  it('salts: two hashes of the same password differ', async () => {
    const [a, b] = await Promise.all([
      hasher.hash('abcdefg1'),
      hasher.hash('abcdefg1'),
    ]);

    expect(a).not.toBe(b);
  });

  it('verifies the right password and rejects a wrong one', async () => {
    const hash = await hasher.hash(' abcdefg1');

    expect(await hasher.verify(hash, ' abcdefg1')).toBe(true);
    expect(await hasher.verify(hash, 'abcdefg1')).toBe(false);
  });

  it('verifyDummy resolves false and really compares', async () => {
    const service = new HashingService();
    await service.onModuleInit();
    const spy = jest.mocked(bcrypt.compare);
    spy.mockClear();

    await expect(service.verifyDummy('abcdefg1')).resolves.toBe(false);

    expect(spy).toHaveBeenCalledTimes(1);
  });
});
