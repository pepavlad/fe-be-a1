import type { ArgumentsHost } from '@nestjs/common';
import {
  BadRequestException,
  HttpException,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';

import { RbacAdminFilter } from '@/modules/rbac/filters/rbac-admin.filter';
import {
  NameTakenError,
  NotFoundError,
  PermissionDeniedError,
} from '@/modules/rbac/rbac.errors';

function setup(request: Record<string, unknown> = {}) {
  const reply = {
    status: jest.fn().mockReturnThis(),
    send: jest.fn().mockReturnThis(),
  };
  const req = {
    userId: 'actor-1',
    rbacOperation: 'RolesController.create',
    body: { name: 'editor', description: 'secret-desc' },
    ...request,
  };
  const host = {
    switchToHttp: () => ({ getResponse: () => reply, getRequest: () => req }),
  } as unknown as ArgumentsHost;
  const audit = { adminRejected: jest.fn() };
  return { reply, host, audit, filter: new RbacAdminFilter(audit as never) };
}

describe('RbacAdminFilter', () => {
  let errorSpy: jest.SpyInstance;
  beforeEach(() => {
    errorSpy = jest.spyOn(Logger.prototype, 'error').mockImplementation();
  });
  afterEach(() => errorSpy.mockRestore());

  it('logs 409 without the body', () => {
    const { reply, host, audit, filter } = setup();
    const err = new NameTakenError();
    filter.catch(err, host);
    expect(reply.status).toHaveBeenCalledWith(409);
    expect(reply.send).toHaveBeenCalledWith(err.getResponse());
    expect(audit.adminRejected).toHaveBeenCalledWith({
      actorUserId: 'actor-1',
      operation: 'RolesController.create',
      status: 409,
    });
    expect(JSON.stringify(audit.adminRejected.mock.calls)).not.toContain(
      'secret-desc',
    );
  });

  it.each([
    [new BadRequestException(['name must match']), 400],
    [new PermissionDeniedError(), 403],
    [new NotFoundError(), 404],
  ])('audits %s as a rejection', (err, status) => {
    const { host, audit, filter } = setup();
    filter.catch(err, host);
    expect(audit.adminRejected).toHaveBeenCalledWith(
      expect.objectContaining({ status }),
    );
  });

  it('does not audit 401 (authentication rejects before RBAC)', () => {
    const { reply, host, audit, filter } = setup({ userId: undefined });
    filter.catch(new UnauthorizedException(), host);
    expect(reply.status).toHaveBeenCalledWith(401);
    expect(audit.adminRejected).not.toHaveBeenCalled();
  });

  it('wraps a string response as JSON', () => {
    const { reply, host, filter } = setup();
    filter.catch(new HttpException('nope', 418), host);
    expect(reply.send).toHaveBeenCalledWith({
      statusCode: 418,
      message: 'nope',
    });
  });

  it('non-HttpException → 503 service_unavailable', () => {
    const { reply, host, audit, filter } = setup();
    filter.catch(new Error('connection terminated'), host);
    expect(reply.status).toHaveBeenCalledWith(503);
    const [body] = reply.send.mock.calls[0] as [Record<string, unknown>];
    expect(body).toMatchObject({ code: 'service_unavailable' });
    expect(JSON.stringify(body)).not.toContain('connection terminated');
    expect(errorSpy).toHaveBeenCalledWith('Error');
    expect(audit.adminRejected).toHaveBeenCalledWith({
      actorUserId: 'actor-1',
      operation: 'RolesController.create',
      status: 503,
    });
  });

  it('logs the error name only, never a message with a secret', () => {
    const { host, filter } = setup();
    class DriverError extends Error {
      name = 'DriverError';
    }
    filter.catch(new DriverError('password=hunter2-secret-value'), host);
    expect(errorSpy).toHaveBeenCalledTimes(1);
    expect(errorSpy).toHaveBeenCalledWith('DriverError');
    expect(JSON.stringify(errorSpy.mock.calls)).not.toContain('hunter2');
  });

  it('logs a non-Error throwable without its object', () => {
    const { host, filter } = setup();
    filter.catch({ secret: 'x' }, host);
    expect(errorSpy).toHaveBeenCalledWith('unknown');
  });

  it('falls back to an unknown operation when the guard did not name one', () => {
    const { host, audit, filter } = setup({ rbacOperation: undefined });
    filter.catch(new NotFoundError(), host);
    expect(audit.adminRejected).toHaveBeenCalledWith(
      expect.objectContaining({ operation: 'unknown' }),
    );
  });
});
