import {
  isPasswordPolicyValid,
  normalizeEmail,
} from '@/modules/registration/utils/normalize';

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

describe('isPasswordPolicyValid', () => {
  it.each([
    ['abcdefg1', true],
    ['abcdefgh', false], // no digit
    ['12345678', false], // no letter
    ['abc123', false], // too short
    ['пароль12', true], // Cyrillic letters
    [' abcdefg1', true], // leading space is a regular character
    ['abcdefg1 ', true], // trailing space is a regular character
    ['        ', false],
    ['a'.repeat(71) + '1', true], // 72 bytes
    ['a'.repeat(72) + '1', false], // 73 bytes
    ['п'.repeat(36) + '1', false], // 73 bytes, only 37 chars
    ['п'.repeat(35) + '1', true], // 71 bytes
  ])('%j -> %s', (password, expected) => {
    expect(isPasswordPolicyValid(password)).toBe(expected);
  });
});
