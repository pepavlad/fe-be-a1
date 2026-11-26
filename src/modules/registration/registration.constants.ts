export enum ConfirmationMethod {
  Otp = 'otp',
  MagicLink = 'magic_link',
}

export const PASSWORD_MIN_LENGTH = 8;
/** bcrypt reads only the first 72 bytes, so longer input is rejected, not truncated. */
export const PASSWORD_MAX_BYTES = 72;

export const EMAIL_MAX_LENGTH = 320;

export const MS_PER_SECOND = 1000;

export const CONFIRMATION_TTL_SECONDS = 600;
export const RESEND_AFTER_SECONDS = 60;

export const OTP_LENGTH = 6;
export const OTP_MAX_ATTEMPTS = 5;
export const LINK_TOKEN_BYTES = 32;
/** base64url length of LINK_TOKEN_BYTES random bytes, no padding. */
export const LINK_TOKEN_LENGTH = 43;
