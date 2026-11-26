import type { ArgumentsHost } from '@nestjs/common';
import { Logger } from '@nestjs/common';

import { ResendTooSoonError } from '@/modules/auth/auth.errors';
import { AuthErrorsFilter } from '@/modules/auth/filters/auth-errors.filter';

function setup() {
  const reply = {
    status: jest.fn().mockReturnThis(),
    header: jest.fn().mockReturnThis(),
    send: jest.fn().mockReturnThis(),
  };
  const host = {
    switchToHttp: () => ({ getResponse: () => reply }),
  } as unknown as ArgumentsHost;
  return { reply, host, filter: new AuthErrorsFilter() };
}

describe('AuthErrorsFilter', () => {
  let logSpy: jest.SpyInstance;
  beforeEach(() => {
    logSpy = jest.spyOn(Logger.prototype, 'error').mockImplementation();
  });
  afterEach(() => logSpy.mockRestore());

  it('passes an HttpException through with Retry-After for ResendTooSoon', () => {
    const { reply, host, filter } = setup();
    const err = new ResendTooSoonError(5);
    filter.catch(err, host);
    expect(reply.status).toHaveBeenCalledWith(429);
    expect(reply.header).toHaveBeenCalledWith('Retry-After', '5');
    expect(reply.send).toHaveBeenCalledWith(err.getResponse());
    expect(logSpy).not.toHaveBeenCalled();
  });

  it('turns an unknown error into a 503 without leaking the message', () => {
    const { reply, host, filter } = setup();
    filter.catch(new Error('connection terminated'), host);
    expect(reply.status).toHaveBeenCalledWith(503);
    const [body] = reply.send.mock.calls[0] as [Record<string, unknown>];
    expect(body).toMatchObject({ code: 'service_unavailable' });
    expect(JSON.stringify(body)).not.toContain('connection terminated');
    expect(logSpy).toHaveBeenCalledWith('connection terminated');
  });

  it('logs a non-Error throwable without its object', () => {
    const { host, filter } = setup();
    filter.catch({ secret: 'x' }, host);
    expect(logSpy).toHaveBeenCalledWith('Unknown error');
  });
});
