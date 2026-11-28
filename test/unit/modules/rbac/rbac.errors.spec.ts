import { HttpException } from '@nestjs/common';

import * as rbacErrors from '@/modules/rbac/rbac.errors';
import {
  ActionInUseError,
  GrantExistsError,
  InUseError,
  LastAdminError,
  NameTakenError,
  NotFoundError,
  PermissionDeniedError,
  RbacErrorCode,
  RbacServiceUnavailableError,
  UnknownActionError,
} from '@/modules/rbac/rbac.errors';

describe('rbac errors', () => {
  it.each<[string, () => HttpException, number, string]>([
    [
      'PermissionDeniedError',
      () => new PermissionDeniedError(),
      403,
      'permission_denied',
    ],
    ['NotFoundError', () => new NotFoundError(), 404, 'not_found'],
    ['NameTakenError', () => new NameTakenError(), 409, 'name_taken'],
    ['GrantExistsError', () => new GrantExistsError(), 409, 'grant_exists'],
    ['InUseError', () => new InUseError(), 409, 'in_use'],
    ['ActionInUseError', () => new ActionInUseError(), 409, 'action_in_use'],
    ['LastAdminError', () => new LastAdminError(), 409, 'last_admin'],
    [
      'UnknownActionError',
      () => new UnknownActionError(),
      400,
      'unknown_action',
    ],
    [
      'RbacServiceUnavailableError',
      () => new RbacServiceUnavailableError(),
      503,
      'service_unavailable',
    ],
  ])('%s -> %i %s', (_name, make, status, code) => {
    const err = make();

    expect(err.getStatus()).toBe(status);
    const body = err.getResponse() as Record<string, unknown>;

    expect(Object.keys(body).sort()).toEqual(['code', 'message', 'statusCode']);
    expect(body).toMatchObject({ statusCode: status, code });
    expect(typeof body.message).toBe('string');
    expect(Object.values(RbacErrorCode)).toContain(code);
  });

  it('PermissionDeniedError body is exactly the generic 403', () => {
    expect(new PermissionDeniedError().getResponse()).toEqual({
      statusCode: 403,
      code: 'permission_denied',
      message: 'Forbidden',
    });
  });

  it('the old access codes are gone', () => {
    expect(RbacErrorCode).toMatchObject({
      PermissionDenied: 'permission_denied',
    });
    expect(Object.values(RbacErrorCode)).not.toContain('forbidden');
    expect(Object.values(RbacErrorCode)).not.toContain('policy_unavailable');
    expect(Object.keys(rbacErrors)).not.toContain('AccessDeniedError');
    expect(Object.keys(rbacErrors)).not.toContain('PolicyUnavailableError');
  });
});
