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
});
