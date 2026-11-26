export enum LoginMethod {
  Otp = 'otp',
  MagicLink = 'magic_link',
}

export enum ConsumedReason {
  Confirmed = 'confirmed',
  Replaced = 'replaced',
  AttemptsExhausted = 'attempts_exhausted',
  UserInactive = 'user_inactive',
}

export type TokenUse = 'access' | 'refresh';

export const ACCESS_TTL_SECONDS = 900;
export const REFRESH_TTL_SECONDS = 2592000;
export const CLOCK_TOLERANCE_SECONDS = 30;

export const CHALLENGE_TTL_SECONDS = 600;
export const RESEND_AFTER_SECONDS = 60;

export const OTP_LENGTH = 6;
export const OTP_MAX_ATTEMPTS = 5;
export const LINK_SECRET_BYTES = 32;

export const ACCESS_COOKIE = 'access_token';
export const REFRESH_COOKIE = 'refresh_token';
export const REFRESH_COOKIE_PATH = '/auth/refresh';

export const CSRF_HEADER = 'x-csrf-protection';
