import { HttpException, HttpStatus } from '@nestjs/common';

export type UnavailableDependency =
  | 'users'
  | 'rbac_version'
  | 'rbac_snapshot'
  | 'route_configuration';

/**
 * Authorization could not be decided because a dependency is down. Lives in
 * core so any module can raise or map it without depending on rbac. The
 * dependency is for logs only and never reaches the response body.
 */
export class AuthorizationUnavailableError extends HttpException {
  constructor(readonly dependency: UnavailableDependency) {
    super(
      {
        statusCode: HttpStatus.SERVICE_UNAVAILABLE,
        code: 'authorization_unavailable',
        message: 'Authorization temporarily unavailable',
      },
      HttpStatus.SERVICE_UNAVAILABLE,
    );
  }
}

/** The actor is authenticated but does not own the resource. Core for the same reason. */
export class OwnershipDeniedError extends HttpException {
  constructor() {
    super(
      {
        statusCode: HttpStatus.FORBIDDEN,
        code: 'ownership_denied',
        message: 'Forbidden',
      },
      HttpStatus.FORBIDDEN,
    );
  }
}
