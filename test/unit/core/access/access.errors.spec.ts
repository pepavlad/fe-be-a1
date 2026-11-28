import {
  AuthorizationUnavailableError,
  OwnershipDeniedError,
} from '@/core/access/access.errors';

describe('AuthorizationUnavailableError', () => {
  it('is a 503 with a fixed body and keeps the dependency off the wire', () => {
    const err = new AuthorizationUnavailableError('users');
    expect(err.getStatus()).toBe(503);
    expect(err.getResponse()).toEqual({
      statusCode: 503,
      code: 'authorization_unavailable',
      message: 'Authorization temporarily unavailable',
    });
    expect(err.dependency).toBe('users');
    expect(JSON.stringify(err.getResponse())).not.toContain('users');
  });
});

describe('OwnershipDeniedError', () => {
  it('is a 403 ownership_denied', () => {
    const err = new OwnershipDeniedError();
    expect(err.getStatus()).toBe(403);
    expect(err.getResponse()).toEqual({
      statusCode: 403,
      code: 'ownership_denied',
      message: 'Forbidden',
    });
  });
});
