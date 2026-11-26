import { HttpException, HttpStatus } from '@nestjs/common';

export const ErrorCode = {
  EmailTaken: 'EMAIL_TAKEN',
  InvalidConfirmation: 'INVALID_CONFIRMATION',
  AttemptsExhausted: 'ATTEMPTS_EXHAUSTED',
  ResendTooSoon: 'RESEND_TOO_SOON',
  MailUnavailable: 'MAIL_UNAVAILABLE',
} as const;

function body(
  statusCode: HttpStatus,
  code: string,
  message: string,
  extra: Record<string, unknown> = {},
) {
  return { statusCode, code, message, ...extra };
}

export class EmailTakenError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.CONFLICT,
        ErrorCode.EmailTaken,
        'Email already registered',
      ),
      HttpStatus.CONFLICT,
    );
  }
}

export class InvalidConfirmationError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.BAD_REQUEST,
        ErrorCode.InvalidConfirmation,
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
        HttpStatus.BAD_REQUEST,
        ErrorCode.AttemptsExhausted,
        'Too many failed attempts, request a new code',
      ),
      HttpStatus.BAD_REQUEST,
    );
  }
}

export class ResendTooSoonError extends HttpException {
  constructor(readonly retryAfterSeconds: number) {
    super(
      body(
        HttpStatus.TOO_MANY_REQUESTS,
        ErrorCode.ResendTooSoon,
        'Confirmation was sent recently, try again later',
        { retryAfterSeconds },
      ),
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }
}

/** Stable machine-readable reason for the audit log; never includes user input. */
export function errorReason(error: unknown): string {
  if (error instanceof HttpException) {
    const response = error.getResponse();
    if (typeof response === 'object' && 'code' in response) {
      return String(response.code);
    }
    return `HTTP_${error.getStatus()}`;
  }

  return 'INTERNAL_ERROR';
}

export class MailUnavailableError extends HttpException {
  constructor() {
    super(
      body(
        HttpStatus.SERVICE_UNAVAILABLE,
        ErrorCode.MailUnavailable,
        'Could not send the confirmation email, try to resend later',
      ),
      HttpStatus.SERVICE_UNAVAILABLE,
    );
  }
}
