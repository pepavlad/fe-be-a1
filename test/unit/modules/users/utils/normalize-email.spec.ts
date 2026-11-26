import { normalizeEmail } from '@/modules/users/utils/normalize-email';

describe('normalizeEmail', () => {
  it('trims and lowercases', () => {
    expect(normalizeEmail('  User+Tag@Example.COM ')).toBe(
      'user+tag@example.com',
    );
  });

  it('keeps plus-tagged address distinct from the base address', () => {
    expect(normalizeEmail('user+tag@example.com')).not.toBe(
      normalizeEmail('user@example.com'),
    );
  });
});
