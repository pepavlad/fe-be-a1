import { HttpException, HttpStatus } from '@nestjs/common';

export const RbacErrorCode = {
  Forbidden: 'forbidden',
  PolicyUnavailable: 'policy_unavailable',
  NotFound: 'not_found',
  NameTaken: 'name_taken',
  GrantExists: 'grant_exists',
  InUse: 'in_use',
  ActionInUse: 'action_in_use',
  LastAdmin: 'last_admin',
  UnknownAction: 'unknown_action',
  ServiceUnavailable: 'service_unavailable',
} as const;

export type RbacErrorCode = (typeof RbacErrorCode)[keyof typeof RbacErrorCode];

abstract class RbacError extends HttpException {
  protected constructor(
    status: HttpStatus,
    code: RbacErrorCode,
    message: string,
  ) {
    super({ statusCode: status, code, message }, status);
  }
}

/** One body for every denial: never says which role/permission is missing. */
export class AccessDeniedError extends RbacError {
  constructor() {
    super(HttpStatus.FORBIDDEN, RbacErrorCode.Forbidden, 'Forbidden');
  }
}

/** The database or a current policy snapshot is unavailable. */
export class PolicyUnavailableError extends RbacError {
  constructor() {
    super(
      HttpStatus.SERVICE_UNAVAILABLE,
      RbacErrorCode.PolicyUnavailable,
      'Access policy temporarily unavailable',
    );
  }
}

export class NotFoundError extends RbacError {
  constructor() {
    super(HttpStatus.NOT_FOUND, RbacErrorCode.NotFound, 'Not found');
  }
}

export class NameTakenError extends RbacError {
  constructor() {
    super(
      HttpStatus.CONFLICT,
      RbacErrorCode.NameTaken,
      'Name is already taken',
    );
  }
}

export class GrantExistsError extends RbacError {
  constructor() {
    super(
      HttpStatus.CONFLICT,
      RbacErrorCode.GrantExists,
      'The role already has a grant on this permission',
    );
  }
}

export class InUseError extends RbacError {
  constructor() {
    super(HttpStatus.CONFLICT, RbacErrorCode.InUse, 'The entity is in use');
  }
}

export class ActionInUseError extends RbacError {
  constructor() {
    super(
      HttpStatus.CONFLICT,
      RbacErrorCode.ActionInUse,
      'An action to remove is used by a grant',
    );
  }
}

export class LastAdminError extends RbacError {
  constructor() {
    super(
      HttpStatus.CONFLICT,
      RbacErrorCode.LastAdmin,
      'The change would leave no user with rbac manage',
    );
  }
}

export class UnknownActionError extends RbacError {
  constructor() {
    super(
      HttpStatus.BAD_REQUEST,
      RbacErrorCode.UnknownAction,
      'Action does not belong to the permission',
    );
  }
}

/** Unexpected failure on an admin route. */
export class RbacServiceUnavailableError extends RbacError {
  constructor() {
    super(
      HttpStatus.SERVICE_UNAVAILABLE,
      RbacErrorCode.ServiceUnavailable,
      'Service temporarily unavailable',
    );
  }
}

/** `restrict_violation` (ON DELETE RESTRICT) and `foreign_key_violation`. */
const FK_CODES = new Set(['23001', '23503']);

export function isForeignKeyViolation(error: unknown): boolean {
  const code = (error as { driverError?: { code?: string } } | null)
    ?.driverError?.code;
  return code !== undefined && FK_CODES.has(code);
}
