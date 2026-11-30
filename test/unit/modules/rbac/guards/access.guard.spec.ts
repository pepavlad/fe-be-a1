import type { ExecutionContext } from '@nestjs/common';
import { HttpException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';

import { AuthorizationUnavailableError } from '@/core/access/access.errors';
import { Public } from '@/core/access/public.decorator';
import { AcceptReceipt } from '@/core/access/receipt.decorator';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@/modules/auth/auth.errors';
import { RequirePermission } from '@/modules/rbac/decorators/require-permission.decorator';
import { AccessGuard } from '@/modules/rbac/guards/access.guard';
import { PermissionDeniedError } from '@/modules/rbac/rbac.errors';

@RequirePermission('docs', 'read')
class DocsController {
  @Public()
  open() {}

  read() {}

  @RequirePermission('docs', 'write')
  write() {}

  @Public()
  @RequirePermission('docs', 'write')
  conflicting() {}
}

@Public()
class OpenController {
  anything() {}

  @RequirePermission('docs', 'read')
  guarded() {}
}

class ProfileController {
  @RequirePermission('users', 'read', {
    foreign: { param: 'userId', action: 'read_any' },
  })
  get() {}
}

class BareController {
  unmarked() {}
}

class ReceiptController {
  @AcceptReceipt('X-Deletion-Receipt')
  status() {}
}

type Handler = (...args: never[]) => unknown;

interface FakeRequest {
  id: string;
  method: string;
  headers: Record<string, string | undefined>;
  userId?: string;
  params?: Record<string, unknown>;
  rbacOperation?: string;
}

function setup() {
  const request: FakeRequest = { id: 'req-1', method: 'GET', headers: {} };
  const csrf = { canActivate: jest.fn().mockReturnValue(true) };
  const accessToken = {
    canActivate: jest.fn(() => {
      request.userId = 'user-1';
      return Promise.resolve(true);
    }),
  };
  const policy = {
    decide: jest.fn().mockResolvedValue({ allowed: true, policyVersion: 7 }),
  };
  const audit = {
    sessionRejected: jest.fn(),
    accessDenied: jest.fn(),
    accessGranted: jest.fn(),
    authorizationUnavailable: jest.fn(),
  };
  const guard = new AccessGuard(
    new Reflector(),
    csrf as never,
    accessToken as never,
    policy as never,
    audit as never,
  );
  /** By name: Nest hands the guard the prototype's function itself. */
  const ctx = <T extends object>(cls: new () => T, name: keyof T & string) =>
    ({
      getClass: () => cls,
      getHandler: () =>
        Object.getOwnPropertyDescriptor(cls.prototype, name)?.value as Handler,
      switchToHttp: () => ({ getRequest: () => request }),
    }) as unknown as ExecutionContext;
  return { guard, ctx, request, csrf, accessToken, policy, audit };
}

async function failure(p: Promise<unknown>): Promise<HttpException> {
  try {
    await p;
  } catch (e) {
    return e as HttpException;
  }
  throw new Error('expected rejection');
}

function expectNothingRan(f: ReturnType<typeof setup>): void {
  expect(f.accessToken.canActivate).not.toHaveBeenCalled();
  expect(f.csrf.canActivate).not.toHaveBeenCalled();
  expect(f.policy.decide).not.toHaveBeenCalled();
}

describe('AccessGuard', () => {
  it('bad declaration is 503 route_configuration before any check', async () => {
    for (const [cls, name] of [
      [BareController, 'unmarked'],
      [DocsController, 'conflicting'],
    ] as const) {
      const f = setup();

      const e = await failure(
        f.guard.canActivate(f.ctx(cls as new () => object, name as never)),
      );

      expect(e).toBeInstanceOf(AuthorizationUnavailableError);
      expect((e as AuthorizationUnavailableError).dependency).toBe(
        'route_configuration',
      );
      expect(e.getStatus()).toBe(503);
      expect(f.request.rbacOperation).toBe(`${cls.name}.${name}`);
      expect(f.audit.authorizationUnavailable).toHaveBeenCalledWith({
        requestId: 'req-1',
        operation: `${cls.name}.${name}`,
        dependency: 'route_configuration',
      });
      expectNothingRan(f);
    }
  });

  it('public skips everything, even with a garbage cookie', async () => {
    const f = setup();
    f.request.headers.cookie = 'access_token=garbage; csrf_token=x';

    await expect(
      f.guard.canActivate(f.ctx(DocsController, 'open')),
    ).resolves.toBe(true);
    await expect(
      f.guard.canActivate(f.ctx(OpenController, 'anything')),
    ).resolves.toBe(true);

    expectNothingRan(f);
    expect(f.request.userId).toBeUndefined();
  });

  it('receipt header present skips access and RBAC', async () => {
    const f = setup();
    f.request.method = 'POST';
    f.request.headers['x-deletion-receipt'] = ' r-123 ';

    await expect(
      f.guard.canActivate(f.ctx(ReceiptController, 'status')),
    ).resolves.toBe(true);

    expectNothingRan(f);
    expect(f.request.userId).toBeUndefined();
    expect(f.request.rbacOperation).toBe('ReceiptController.status');
    expect(f.audit.accessGranted).not.toHaveBeenCalled();
  });

  it('blank receipt header takes the session chain', async () => {
    const f = setup();
    f.request.headers['x-deletion-receipt'] = '   ';
    f.accessToken.canActivate.mockRejectedValue(
      new InvalidSessionError('missing'),
    );

    const e = await failure(
      f.guard.canActivate(f.ctx(ReceiptController, 'status')),
    );

    expect(e).toBeInstanceOf(InvalidSessionError);
    expect(f.accessToken.canActivate).toHaveBeenCalledTimes(1);
    expect(f.audit.sessionRejected).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'ReceiptController.status',
      category: 'missing',
    });
  });

  it('receipt-only route without header is 403 permission_denied after access', async () => {
    const f = setup();

    const e = await failure(
      f.guard.canActivate(f.ctx(ReceiptController, 'status')),
    );

    expect(e).toBeInstanceOf(PermissionDeniedError);
    expect(f.accessToken.canActivate).toHaveBeenCalledTimes(1);
    expect(f.csrf.canActivate).toHaveBeenCalledTimes(1);
    expect(f.policy.decide).not.toHaveBeenCalled();
    expect(f.audit.accessDenied).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'ReceiptController.status',
      actorUserId: 'user-1',
      category: 'permission_denied',
    });
  });

  it('access failure stops before CSRF and RBAC', async () => {
    const f = setup();
    f.accessToken.canActivate.mockRejectedValue(
      new InvalidSessionError('expired'),
    );

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(InvalidSessionError);
    expect(e.getStatus()).toBe(401);
    expect(f.csrf.canActivate).not.toHaveBeenCalled();
    expect(f.policy.decide).not.toHaveBeenCalled();
    expect(f.audit.sessionRejected).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      category: 'expired',
    });
    expect(f.audit.accessDenied).not.toHaveBeenCalled();
  });

  it('foreign origin without a session is 401, not 403', async () => {
    const f = setup();
    f.request.method = 'POST';
    f.request.headers.origin = 'https://evil.example';
    f.csrf.canActivate.mockImplementation(() => {
      throw new CsrfRejectedError();
    });
    f.accessToken.canActivate.mockRejectedValue(
      new InvalidSessionError('missing'),
    );

    const e = await failure(
      f.guard.canActivate(f.ctx(DocsController, 'write')),
    );

    expect(e.getStatus()).toBe(401);
    expect(f.csrf.canActivate).not.toHaveBeenCalled();
  });

  it('CSRF runs after access and before RBAC', async () => {
    const f = setup();

    await expect(
      f.guard.canActivate(f.ctx(DocsController, 'write')),
    ).resolves.toBe(true);

    const [access] = f.accessToken.canActivate.mock.invocationCallOrder;
    const [csrf] = f.csrf.canActivate.mock.invocationCallOrder;
    const [decide] = f.policy.decide.mock.invocationCallOrder;
    expect(access).toBeLessThan(csrf);
    expect(csrf).toBeLessThan(decide);
  });

  it('CSRF rejection is audited as csrf_rejected and stops before RBAC', async () => {
    const f = setup();
    const rejected = new CsrfRejectedError();
    f.csrf.canActivate.mockImplementation(() => {
      throw rejected;
    });

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBe(rejected);
    expect(f.policy.decide).not.toHaveBeenCalled();
    expect(f.audit.accessDenied).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      actorUserId: 'user-1',
      category: 'csrf_rejected',
    });
  });

  it('CSRF returning false is audited as csrf_rejected and throws CsrfRejectedError', async () => {
    const f = setup();
    f.csrf.canActivate.mockReturnValue(false);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(CsrfRejectedError);
    expect(f.policy.decide).not.toHaveBeenCalled();
    expect(f.audit.accessDenied).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      actorUserId: 'user-1',
      category: 'csrf_rejected',
    });
  });

  it('access token check returning false is audited as missing and throws InvalidSessionError', async () => {
    const f = setup();
    f.accessToken.canActivate.mockResolvedValue(false);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(InvalidSessionError);
    expect((e as InvalidSessionError).reason).toBe('missing');
    expect(f.audit.sessionRejected).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      category: 'missing',
    });
    expect(f.csrf.canActivate).not.toHaveBeenCalled();
    expect(f.policy.decide).not.toHaveBeenCalled();
  });

  it('users 503 passes through with dependency users', async () => {
    const f = setup();
    const unavailable = new AuthorizationUnavailableError('users');
    f.accessToken.canActivate.mockRejectedValue(unavailable);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBe(unavailable);
    expect(f.csrf.canActivate).not.toHaveBeenCalled();
    expect(f.policy.decide).not.toHaveBeenCalled();
    expect(f.audit.authorizationUnavailable).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      dependency: 'users',
    });
  });

  it('no user id after access is 503 users', async () => {
    const f = setup();
    f.accessToken.canActivate.mockResolvedValue(true);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(AuthorizationUnavailableError);
    expect((e as AuthorizationUnavailableError).dependency).toBe('users');
    expect(f.csrf.canActivate).not.toHaveBeenCalled();
    expect(f.policy.decide).not.toHaveBeenCalled();
    expect(f.audit.authorizationUnavailable).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      dependency: 'users',
    });
  });

  it('class metadata applies to a handler without its own', async () => {
    const f = setup();

    await expect(
      f.guard.canActivate(f.ctx(DocsController, 'read')),
    ).resolves.toBe(true);

    expect(f.policy.decide).toHaveBeenCalledWith('user-1', 'docs', 'read');
  });

  it('handler metadata overrides class metadata', async () => {
    const f = setup();

    await expect(
      f.guard.canActivate(f.ctx(DocsController, 'write')),
    ).resolves.toBe(true);

    expect(f.policy.decide).toHaveBeenCalledTimes(1);
    expect(f.policy.decide).toHaveBeenCalledWith('user-1', 'docs', 'write');
  });

  it('class @Public does not open a handler with its own @RequirePermission', async () => {
    const f = setup();
    f.policy.decide.mockResolvedValue({ allowed: false, policyVersion: 7 });

    const e = await failure(
      f.guard.canActivate(f.ctx(OpenController, 'guarded')),
    );

    expect(e).toBeInstanceOf(PermissionDeniedError);
    expect(f.accessToken.canActivate).toHaveBeenCalledTimes(1);
    expect(f.csrf.canActivate).toHaveBeenCalledTimes(1);
    expect(f.policy.decide).toHaveBeenCalledWith('user-1', 'docs', 'read');
  });

  it('denied logs permission, action, policyVersion and requestId', async () => {
    const f = setup();
    f.policy.decide.mockResolvedValue({ allowed: false, policyVersion: 9 });

    const e = await failure(
      f.guard.canActivate(f.ctx(DocsController, 'write')),
    );

    expect(e).toBeInstanceOf(PermissionDeniedError);
    expect(e.getResponse()).toEqual({
      statusCode: 403,
      code: 'permission_denied',
      message: 'Forbidden',
    });
    expect(f.audit.accessDenied).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.write',
      actorUserId: 'user-1',
      category: 'permission_denied',
      permission: 'docs',
      action: 'write',
      policyVersion: 9,
    });
    expect(f.audit.accessGranted).not.toHaveBeenCalled();
  });

  it('granted POST logs access.granted; granted GET does not', async () => {
    const post = setup();
    post.request.method = 'POST';

    await expect(
      post.guard.canActivate(post.ctx(DocsController, 'write')),
    ).resolves.toBe(true);

    expect(post.audit.accessGranted).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.write',
      actorUserId: 'user-1',
      permission: 'docs',
      action: 'write',
      policyVersion: 7,
    });

    for (const method of ['GET', 'HEAD', 'OPTIONS']) {
      const safe = setup();
      safe.request.method = method;

      await expect(
        safe.guard.canActivate(safe.ctx(DocsController, 'write')),
      ).resolves.toBe(true);

      expect(safe.audit.accessGranted).not.toHaveBeenCalled();
    }
  });

  it('503 from decide passes through with its dependency', async () => {
    const f = setup();
    const unavailable = new AuthorizationUnavailableError('rbac_version');
    f.policy.decide.mockRejectedValue(unavailable);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBe(unavailable);
    expect(f.audit.authorizationUnavailable).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      dependency: 'rbac_version',
    });
    expect(f.audit.accessDenied).not.toHaveBeenCalled();
  });

  it('unexpected decide error is 503 rbac_snapshot', async () => {
    const f = setup();
    f.policy.decide.mockRejectedValue(new Error('boom'));

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(AuthorizationUnavailableError);
    expect((e as AuthorizationUnavailableError).dependency).toBe(
      'rbac_snapshot',
    );
    expect(f.audit.authorizationUnavailable).toHaveBeenCalledWith({
      requestId: 'req-1',
      operation: 'DocsController.read',
      dependency: 'rbac_snapshot',
    });
    expect(f.audit.accessDenied).not.toHaveBeenCalled();
  });

  describe('foreign action', () => {
    it('same id: one decide for the base action', async () => {
      const f = setup();
      f.request.params = { userId: 'user-1' };

      await expect(
        f.guard.canActivate(f.ctx(ProfileController, 'get')),
      ).resolves.toBe(true);

      expect(f.policy.decide.mock.calls).toEqual([['user-1', 'users', 'read']]);
    });

    it('different id: second decide for the foreign action', async () => {
      const f = setup();
      f.request.params = { userId: 'other' };

      await expect(
        f.guard.canActivate(f.ctx(ProfileController, 'get')),
      ).resolves.toBe(true);

      expect(f.policy.decide.mock.calls).toEqual([
        ['user-1', 'users', 'read'],
        ['user-1', 'users', 'read_any'],
      ]);
    });

    it('foreign denial is 403 permission_denied and audited with the foreign action', async () => {
      const f = setup();
      f.request.params = { userId: 'other' };
      f.policy.decide
        .mockResolvedValueOnce({ allowed: true, policyVersion: 7 })
        .mockResolvedValueOnce({ allowed: false, policyVersion: 7 });

      const e = await failure(
        f.guard.canActivate(f.ctx(ProfileController, 'get')),
      );

      expect(e).toBeInstanceOf(PermissionDeniedError);
      expect(f.audit.accessDenied).toHaveBeenCalledWith({
        requestId: 'req-1',
        operation: 'ProfileController.get',
        actorUserId: 'user-1',
        category: 'permission_denied',
        permission: 'users',
        action: 'read_any',
        policyVersion: 7,
      });
    });

    it('base denial skips the foreign decide', async () => {
      const f = setup();
      f.request.params = { userId: 'other' };
      f.policy.decide.mockResolvedValueOnce({
        allowed: false,
        policyVersion: 7,
      });

      const e = await failure(
        f.guard.canActivate(f.ctx(ProfileController, 'get')),
      );

      expect(e).toBeInstanceOf(PermissionDeniedError);
      expect(f.policy.decide).toHaveBeenCalledTimes(1);
    });

    it('params differing only in case are foreign', async () => {
      const f = setup();
      f.request.params = { userId: 'USER-1' };

      await f.guard.canActivate(f.ctx(ProfileController, 'get'));

      expect(f.policy.decide).toHaveBeenCalledTimes(2);
    });

    it('missing param is foreign', async () => {
      const f = setup();
      f.request.params = {};

      await f.guard.canActivate(f.ctx(ProfileController, 'get'));

      expect(f.policy.decide).toHaveBeenCalledTimes(2);
    });

    it('foreign decide failure is 503', async () => {
      const f = setup();
      f.request.params = { userId: 'other' };
      f.policy.decide
        .mockResolvedValueOnce({ allowed: true, policyVersion: 7 })
        .mockRejectedValueOnce(new Error('x'));

      const e = await failure(
        f.guard.canActivate(f.ctx(ProfileController, 'get')),
      );

      expect(e).toBeInstanceOf(AuthorizationUnavailableError);
      expect((e as AuthorizationUnavailableError).dependency).toBe(
        'rbac_snapshot',
      );
      expect(f.audit.authorizationUnavailable).toHaveBeenCalledWith({
        requestId: 'req-1',
        operation: 'ProfileController.get',
        dependency: 'rbac_snapshot',
      });
    });
  });
});
