import type { ExecutionContext } from '@nestjs/common';
import { HttpException, Logger } from '@nestjs/common';
import { Reflector } from '@nestjs/core';

import { Public } from '@/core/access/public.decorator';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@/modules/auth/auth.errors';
import { RequirePermission } from '@/modules/rbac/decorators/require-permission.decorator';
import { AccessGuard } from '@/modules/rbac/guards/access.guard';
import {
  AccessDeniedError,
  PolicyUnavailableError,
} from '@/modules/rbac/rbac.errors';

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

class BareController {
  unmarked() {}
}

type Handler = (...args: never[]) => unknown;

function setup() {
  const request: { userId?: string; rbacOperation?: string } = {};
  const csrf = { canActivate: jest.fn().mockReturnValue(true) };
  const accessToken = {
    canActivate: jest.fn(() => {
      request.userId = 'user-1';
      return Promise.resolve(true);
    }),
  };
  const policy = { authorize: jest.fn().mockResolvedValue(undefined) };
  const audit = { accessDenied: jest.fn() };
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

describe('AccessGuard', () => {
  let errorSpy: jest.SpyInstance;
  beforeEach(() => {
    errorSpy = jest.spyOn(Logger.prototype, 'error').mockImplementation();
  });
  afterEach(() => errorSpy.mockRestore());

  it('public route skips auth and RBAC', async () => {
    const f = setup();

    await expect(
      f.guard.canActivate(f.ctx(DocsController, 'open')),
    ).resolves.toBe(true);
    await expect(
      f.guard.canActivate(f.ctx(OpenController, 'anything')),
    ).resolves.toBe(true);

    expect(f.csrf.canActivate).not.toHaveBeenCalled();
    expect(f.accessToken.canActivate).not.toHaveBeenCalled();
    expect(f.policy.authorize).not.toHaveBeenCalled();
  });

  it('names the operation on the request before CSRF, for the admin filter', async () => {
    const f = setup();
    f.csrf.canActivate.mockImplementation(() => {
      throw new CsrfRejectedError();
    });

    await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(f.request.rbacOperation).toBe('DocsController.read');
  });

  it('CSRF rejection stops before the access token', async () => {
    const f = setup();
    f.csrf.canActivate.mockImplementation(() => {
      throw new CsrfRejectedError();
    });

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(CsrfRejectedError);
    expect(f.accessToken.canActivate).not.toHaveBeenCalled();
    expect(f.policy.authorize).not.toHaveBeenCalled();
  });

  it('401 from AccessTokenGuard stops before authorize', async () => {
    const f = setup();
    f.accessToken.canActivate.mockRejectedValue(
      new InvalidSessionError('expired'),
    );

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e.getStatus()).toBe(401);
    expect(f.policy.authorize).not.toHaveBeenCalled();
    expect(f.audit.accessDenied).not.toHaveBeenCalled();
  });

  it('missing RequirePermission denies and logs', async () => {
    const f = setup();

    const e = await failure(
      f.guard.canActivate(f.ctx(BareController, 'unmarked')),
    );

    expect(e).toBeInstanceOf(AccessDeniedError);
    expect(f.policy.authorize).not.toHaveBeenCalled();
    expect(errorSpy).toHaveBeenCalledTimes(1);
    expect(String((errorSpy.mock.calls as unknown[][])[0][0])).toContain(
      'BareController.unmarked',
    );
  });

  it('class metadata applies to a handler without its own', async () => {
    const f = setup();

    await expect(
      f.guard.canActivate(f.ctx(DocsController, 'read')),
    ).resolves.toBe(true);

    expect(f.policy.authorize).toHaveBeenCalledWith('user-1', 'docs', 'read');
  });

  it('handler metadata overrides class metadata', async () => {
    const f = setup();

    await expect(
      f.guard.canActivate(f.ctx(DocsController, 'write')),
    ).resolves.toBe(true);

    expect(f.policy.authorize).toHaveBeenCalledTimes(1);
    expect(f.policy.authorize).toHaveBeenCalledWith('user-1', 'docs', 'write');
  });

  it('denial is audited with the operation name', async () => {
    const f = setup();
    const denied = new AccessDeniedError();
    f.policy.authorize.mockRejectedValue(denied);

    const e = await failure(
      f.guard.canActivate(f.ctx(DocsController, 'write')),
    );

    expect(e).toBe(denied);
    expect(f.audit.accessDenied).toHaveBeenCalledWith({
      actorUserId: 'user-1',
      permission: 'docs',
      action: 'write',
      operation: 'DocsController.write',
    });
  });

  it('503 from authorize passes through without a denial audit', async () => {
    const f = setup();
    const unavailable = new PolicyUnavailableError();
    f.policy.authorize.mockRejectedValue(unavailable);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBe(unavailable);
    expect(f.audit.accessDenied).not.toHaveBeenCalled();
  });

  it('an unexpected error from authorize is 503, never allow', async () => {
    const f = setup();
    f.policy.authorize.mockRejectedValue(new Error('boom'));

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(PolicyUnavailableError);
    expect(f.audit.accessDenied).not.toHaveBeenCalled();
  });

  it('no user id after authentication denies without authorize', async () => {
    const f = setup();
    f.accessToken.canActivate.mockResolvedValue(true);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(AccessDeniedError);
    expect(f.policy.authorize).not.toHaveBeenCalled();
  });

  it('class @Public does not open a handler with its own @RequirePermission', async () => {
    const f = setup();

    await expect(
      f.guard.canActivate(f.ctx(OpenController, 'guarded')),
    ).resolves.toBe(true);

    expect(f.csrf.canActivate).toHaveBeenCalledTimes(1);
    expect(f.accessToken.canActivate).toHaveBeenCalledTimes(1);
    expect(f.policy.authorize).toHaveBeenCalledWith('user-1', 'docs', 'read');
  });

  it('class @Public + handler @RequirePermission still denies without the permission', async () => {
    const f = setup();
    f.policy.authorize.mockRejectedValue(new AccessDeniedError());

    const e = await failure(
      f.guard.canActivate(f.ctx(OpenController, 'guarded')),
    );

    expect(e).toBeInstanceOf(AccessDeniedError);
  });

  it('handler with both @Public and @RequirePermission is denied and logged', async () => {
    const f = setup();

    const e = await failure(
      f.guard.canActivate(f.ctx(DocsController, 'conflicting')),
    );

    expect(e).toBeInstanceOf(AccessDeniedError);
    expect(f.csrf.canActivate).not.toHaveBeenCalled();
    expect(f.accessToken.canActivate).not.toHaveBeenCalled();
    expect(f.policy.authorize).not.toHaveBeenCalled();
    expect(errorSpy).toHaveBeenCalledTimes(1);
    const line = String((errorSpy.mock.calls as unknown[][])[0][0]);
    expect(line).toContain('rbac.public_conflict');
    expect(line).toContain('DocsController.conflicting');
  });

  it('a false return from CsrfGuard denies', async () => {
    const f = setup();
    f.csrf.canActivate.mockReturnValue(false);

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(AccessDeniedError);
    expect(f.accessToken.canActivate).not.toHaveBeenCalled();
    expect(f.policy.authorize).not.toHaveBeenCalled();
  });

  it('a false return from AccessTokenGuard denies', async () => {
    const f = setup();
    f.accessToken.canActivate.mockImplementation(() => {
      f.request.userId = 'user-1';
      return Promise.resolve(false);
    });

    const e = await failure(f.guard.canActivate(f.ctx(DocsController, 'read')));

    expect(e).toBeInstanceOf(AccessDeniedError);
    expect(f.policy.authorize).not.toHaveBeenCalled();
  });
});
