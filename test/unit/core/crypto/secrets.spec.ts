import * as crypto from 'crypto';

import {
  hmacSha256Hex,
  randomBase64Url,
  randomDigits,
  safeEqualHex,
} from '@/core/crypto/secrets';

describe('crypto secrets helpers', () => {
  describe('randomDigits', () => {
    it('returns exactly `length` digits, zero-padded', () => {
      for (let i = 0; i < 200; i++) {
        expect(randomDigits(6)).toMatch(/^\d{6}$/);
      }
    });
  });

  describe('randomBase64Url', () => {
    it('encodes `bytes` random bytes as unpadded base64url', () => {
      for (let i = 0; i < 200; i++) {
        expect(randomBase64Url(32)).toMatch(/^[A-Za-z0-9_-]{43}$/);
      }
    });
  });

  describe('hmacSha256Hex', () => {
    it('equals the node createHmac result and is 64 hex chars', () => {
      const expected = crypto
        .createHmac('sha256', 'k')
        .update('v')
        .digest('hex');

      expect(hmacSha256Hex('k', 'v')).toBe(expected);
      expect(hmacSha256Hex('k', 'v')).toMatch(/^[0-9a-f]{64}$/);
    });
  });

  describe('safeEqualHex', () => {
    it('is true for equal values', () => {
      const hash = hmacSha256Hex('k', 'v');

      expect(safeEqualHex(hash, hash)).toBe(true);
    });

    it('is false for different values of the same length', () => {
      expect(
        safeEqualHex(hmacSha256Hex('k', 'v'), hmacSha256Hex('k', 'w')),
      ).toBe(false);
    });

    it('is false for different lengths without throwing', () => {
      expect(() => safeEqualHex('abcd', 'ab')).not.toThrow();
      expect(safeEqualHex('abcd', 'ab')).toBe(false);
    });
  });
});
