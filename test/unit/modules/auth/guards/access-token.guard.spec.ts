import type { ExecutionContext } from '@nestjs/common';
import { HttpException, Logger } from '@nestjs/common';

import { AuthorizationUnavailableError } from '@/core/access/access.errors';
import { InvalidSessionError } from '@/modules/auth/auth.errors';
import { AccessTokenGuard } from '@/modules/auth/guards/access-token.guard';

function setup(authenticate: jest.Mock) {
  const request: { cookies: Record<string, string>; userId?: string } = {
    cookies: { access_token: 'tok' },
  };
  const ctx = {
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
  const guard = new AccessTokenGuard({
    authenticateAccess: authenticate,
  } as never);
  return { guard, ctx, request, authenticate };
}

async function failure(p: Promise<unknown>): Promise<HttpException> {
  try {
    await p;
  } catch (e) {
    return e as HttpException;
  }
  throw new Error('expected rejection');
}

describe('AccessTokenGuard', () => {
  let logSpy: jest.SpyInstance;
  beforeEach(() => {
    logSpy = jest.spyOn(Logger.prototype, 'error').mockImplementation();
  });
  afterEach(() => logSpy.mockRestore());

  it('sets req.userId from the access cookie', async () => {
    const { guard, ctx, request, authenticate } = setup(
      jest.fn().mockResolvedValue('user-1'),
    );
    await expect(guard.canActivate(ctx)).resolves.toBe(true);
    expect(request.userId).toBe('user-1');
    expect(authenticate).toHaveBeenCalledWith('tok');
  });

  it('propagates InvalidSessionError as 401', async () => {
    const { guard, ctx } = setup(
      jest.fn().mockRejectedValue(new InvalidSessionError('expired')),
    );
    const e = await failure(guard.canActivate(ctx));
    expect(e.getStatus()).toBe(401);
    expect(logSpy).not.toHaveBeenCalled();
  });

  it('maps a non-HTTP error to 503 authorization_unavailable without logging the message', async () => {
    const { guard, ctx } = setup(
      jest.fn().mockRejectedValue(new TypeError('db down secret')),
    );
    const e = await failure(guard.canActivate(ctx));
    expect(e).toBeInstanceOf(AuthorizationUnavailableError);
    expect((e as AuthorizationUnavailableError).dependency).toBe('users');
    expect(e.getStatus()).toBe(503);
    expect(e.getResponse()).toMatchObject({
      code: 'authorization_unavailable',
    });
    const [[line]] = logSpy.mock.calls as [[string]];
    expect(JSON.parse(line)).toEqual({
      event: 'auth.access_lookup_failed',
      errorName: 'TypeError',
    });
    expect(line).not.toContain('db down');
  });
});
