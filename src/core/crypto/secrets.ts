import * as crypto from 'crypto';

/** HMAC-SHA256 of `value` under `key`, as lowercase hex. */
export function hmacSha256Hex(key: string, value: string): string {
  return crypto.createHmac('sha256', key).update(value).digest('hex');
}

/**
 * Constant-time comparison of two hex strings.
 * Different lengths return false without calling timingSafeEqual, which would throw.
 */
export function safeEqualHex(expectedHex: string, actualHex: string): boolean {
  const expected = Buffer.from(expectedHex);
  const actual = Buffer.from(actualHex);

  return (
    expected.length === actual.length &&
    crypto.timingSafeEqual(expected, actual)
  );
}

/** Uniformly random decimal string of exactly `length` digits, zero-padded. */
export function randomDigits(length: number): string {
  return crypto
    .randomInt(0, 10 ** length)
    .toString()
    .padStart(length, '0');
}

/** `bytes` random bytes encoded as unpadded base64url. */
export function randomBase64Url(bytes: number): string {
  return crypto.randomBytes(bytes).toString('base64url');
}
