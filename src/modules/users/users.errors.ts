import { HttpException, HttpStatus } from '@nestjs/common';

/** A user with this email already exists, in any status. */
export class UserEmailTakenError extends Error {
  constructor() {
    super('User email is already taken');
    this.name = 'UserEmailTakenError';
  }
}

/** Postgres `unique_violation`, as surfaced by TypeORM's QueryFailedError. */
export function isUniqueViolation(error: unknown): boolean {
  const driverError = (error as { driverError?: { code?: string } } | null)
    ?.driverError;

  return driverError?.code === '23505';
}

/** 404 for a missing user, a hidden user or a missing photo. Same body for all. */
export class UserNotFoundError extends HttpException {
  constructor() {
    super(
      {
        statusCode: HttpStatus.NOT_FOUND,
        code: 'not_found',
        message: 'Not Found',
      },
      HttpStatus.NOT_FOUND,
    );
  }
}

/** 503 for a database or storage failure. The cause is for logs only. */
export class UsersServiceUnavailableError extends HttpException {
  constructor() {
    super(
      {
        statusCode: HttpStatus.SERVICE_UNAVAILABLE,
        code: 'service_unavailable',
        message: 'Service temporarily unavailable',
      },
      HttpStatus.SERVICE_UNAVAILABLE,
    );
  }
}
