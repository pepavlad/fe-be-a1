import { Logger } from '@nestjs/common';

import { UsersAuditService } from '@/modules/users/users-audit.service';

describe('UsersAuditService', () => {
  afterEach(() => jest.restoreAllMocks());

  const base = {
    requestId: 'r1',
    actorUserId: 'a',
    operation: 'profile' as const,
    scope: 'foreign' as const,
    targetUserId: 'b',
    durationMs: 5,
  };

  it('writes only whitelisted fields', () => {
    const spy = jest.spyOn(Logger.prototype, 'log').mockImplementation();
    new UsersAuditService().read({
      ...base,
      result: 'success',
      email: 'x@y.z',
      photoKey: 'secret-key',
      displayName: 'Bob',
    } as never);
    const line = JSON.parse(String(spy.mock.calls[0][0])) as Record<
      string,
      unknown
    >;
    expect(line).toEqual({
      event: 'users.read',
      outcome: 'success',
      ...base,
      result: 'success',
    });
    expect(JSON.stringify(line)).not.toMatch(/x@y.z|secret-key|Bob/);
  });

  it.each([
    ['not_found', 'warn'],
    ['rate_limited', 'warn'],
    ['unavailable', 'error'],
    ['inconsistent', 'error'],
  ] as const)('%s logs at %s', (result, level) => {
    const spy = jest.spyOn(Logger.prototype, level).mockImplementation();
    new UsersAuditService().read({
      ...base,
      result,
      dependency: 'storage',
      errorName: 'E',
    });
    expect(spy).toHaveBeenCalledTimes(1);
    const line = JSON.parse(String(spy.mock.calls[0][0])) as Record<
      string,
      unknown
    >;
    expect(line).toMatchObject({
      outcome: 'failure',
      dependency: 'storage',
      errorName: 'E',
    });
  });
});
