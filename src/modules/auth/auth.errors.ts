import { HttpException, HttpStatus } from '@nestjs/common';

import type { ChallengeFailureBody, SessionRejectReason } from './auth.types';

export const AuthErrorCode = {
  InvalidCredentials: 'invalid_credentials',
  InvalidSession: 'invalid_session',
  InvalidConfirmation: 'invalid_confirmation',
  AttemptsExhausted: 'attempts_exhausted',
  ResendTooSoon: 'resend_too_soon',
  CsrfRejected: 'csrf_rejected',
  MailUnavailable: 'mail_unavailable',
  ServiceUnavailable: 'service_unavailable',
} as const;

function body(
  statusCode: HttpStatus,
  code: string,
  message: string,
  extra: Record<string, unknown> = {},
) {
  return { statusCode, code, message, ...extra };
}

export class InvalidCredentialsError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.UNAUTHORIZED,
        AuthErrorCode.InvalidCredentials,
        'Invalid credentials',
      ),
      HttpStatus.UNAUTHORIZED,
    );
  }
}

/** One body for every access/refresh failure; never reveals which check failed (the reason is for logs only). */
export class InvalidSessionError extends HttpException {
  constructor(readonly reason: SessionRejectReason) {
    super(
      body(
        HttpStatus.UNAUTHORIZED,
        AuthErrorCode.InvalidSession,
        'Invalid session',
      ),
      HttpStatus.UNAUTHORIZED,
    );
  }
}

export class InvalidConfirmationError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.BAD_REQUEST,
        AuthErrorCode.InvalidConfirmation,
        'Invalid or expired confirmation',
      ),
      HttpStatus.BAD_REQUEST,
    );
  }
}

export class AttemptsExhaustedError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.TOO_MANY_REQUESTS,
        AuthErrorCode.AttemptsExhausted,
        'Too many failed attempts, log in again',
      ),
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }
}

export class ResendTooSoonError extends HttpException {
  constructor(readonly retryAfterSeconds: number) {
    super(
      body(
        HttpStatus.TOO_MANY_REQUESTS,
        AuthErrorCode.ResendTooSoon,
        'Confirmation was sent recently, try again later',
        { retryAfterSeconds },
      ),
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }
}

export class CsrfRejectedError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.FORBIDDEN,
        AuthErrorCode.CsrfRejected,
        'Request rejected',
      ),
      HttpStatus.FORBIDDEN,
    );
  }
}

export class MailUnavailableError extends HttpException {
  constructor(extra?: ChallengeFailureBody) {
    super(
      body(
        HttpStatus.SERVICE_UNAVAILABLE,
        AuthErrorCode.MailUnavailable,
        'Could not send the confirmation email, try to resend later',
        extra ? { ...extra } : {},
      ),
      HttpStatus.SERVICE_UNAVAILABLE,
    );
  }
}

export class ServiceUnavailableError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.SERVICE_UNAVAILABLE,
        AuthErrorCode.ServiceUnavailable,
        'Service temporarily unavailable',
      ),
      HttpStatus.SERVICE_UNAVAILABLE,
    );
  }
}
