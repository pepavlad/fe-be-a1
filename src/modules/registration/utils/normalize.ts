import {
  PASSWORD_MAX_BYTES,
  PASSWORD_MIN_LENGTH,
} from '../registration.constants';

const LETTER = /\p{L}/u;
const DIGIT = /\p{Nd}/u;

/**
 * Policy: at least 8 characters, at least one letter of any alphabet and one
 * digit, at most 72 UTF-8 bytes. Surrounding whitespace is part of the password.
 */
export function isPasswordPolicyValid(password: string): boolean {
  return (
    [...password].length >= PASSWORD_MIN_LENGTH &&
    Buffer.byteLength(password, 'utf8') <= PASSWORD_MAX_BYTES &&
    LETTER.test(password) &&
    DIGIT.test(password)
  );
}
