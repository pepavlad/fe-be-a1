import { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ThrottlerException, ThrottlerStorageService } from '@nestjs/throttler';

import { ProfileThrottlerGuard } from '@/modules/users/guards/profile-throttler.guard';
import { UsersAuditService } from '@/modules/users/users-audit.service';
import { UsersController } from '@/modules/users/users.controller';
import {
  PROFILE_READ_FOREIGN_LIMIT,
  PROFILE_READ_SELF_LIMIT,
  PROFILE_READ_TTL_MS,
} from '@/modules/users/users.constants';

type Handler = 'getProfile' | 'getPhoto';

function ctx(
  actor: string,
  target: string,
  handler: Handler = 'getProfile',
): ExecutionContext {
  const req = { id: 'req-1', userId: actor, params: { userId: target } };
  const res = { header: jest.fn(), elapsedTime: 12.4 };
  return {
    getHandler: () => UsersController.prototype[handler],
    getClass: () => UsersController,
    switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }),
  } as unknown as ExecutionContext;
}

describe('ProfileThrottlerGuard', () => {
  let guard: ProfileThrottlerGuard;
  let audit: { read: jest.Mock };
  let storage: ThrottlerStorageService;

  beforeEach(async () => {
    audit = { read: jest.fn() };
    storage = new ThrottlerStorageService();
    guard = new ProfileThrottlerGuard(
      // Same shape as the app-wide options: these must not apply.
      {
        throttlers: [
          { name: 'default', ttl: 1000, limit: 1 },
          { name: 'registration', ttl: 1000, limit: 1 },
          { name: 'auth', ttl: 1000, limit: 1 },
        ],
      },
      storage,
      new Reflector(),
      audit as unknown as UsersAuditService,
    );
    await guard.onModuleInit();
  });

  afterEach(() => storage.onApplicationShutdown());

  async function hit(n: number, make: () => ExecutionContext): Promise<void> {
    for (let i = 0; i < n; i++) {
      await expect(guard.canActivate(make())).resolves.toBe(true);
    }
  }

  it('uses the fixed constants', () => {
    expect(PROFILE_READ_TTL_MS).toBe(60_000);
    expect(PROFILE_READ_SELF_LIMIT).toBe(120);
    expect(PROFILE_READ_FOREIGN_LIMIT).toBe(60);
  });

  it('self allows 120 then 429', async () => {
    await hit(120, () => ctx('a', 'a'));
    await expect(guard.canActivate(ctx('a', 'a'))).rejects.toBeInstanceOf(
      ThrottlerException,
    );
  });

  it('foreign allows 60 then 429', async () => {
    await hit(60, () => ctx('a', 'b'));
    await expect(guard.canActivate(ctx('a', 'b'))).rejects.toBeInstanceOf(
      ThrottlerException,
    );
  });

  it('self and foreign buckets are independent', async () => {
    await hit(60, () => ctx('a', 'b'));
    await expect(guard.canActivate(ctx('a', 'b'))).rejects.toBeInstanceOf(
      ThrottlerException,
    );
    await expect(guard.canActivate(ctx('a', 'a'))).resolves.toBe(true);
  });

  it('profile and photo share a bucket', async () => {
    await hit(30, () => ctx('a', 'b', 'getProfile'));
    await hit(30, () => ctx('a', 'b', 'getPhoto'));
    await expect(
      guard.canActivate(ctx('a', 'b', 'getPhoto')),
    ).rejects.toBeInstanceOf(ThrottlerException);
    await expect(
      guard.canActivate(ctx('a', 'b', 'getProfile')),
    ).rejects.toBeInstanceOf(ThrottlerException);
  });

  it('actors are independent', async () => {
    await hit(60, () => ctx('a', 'x'));
    await expect(guard.canActivate(ctx('a', 'x'))).rejects.toBeInstanceOf(
      ThrottlerException,
    );
    await expect(guard.canActivate(ctx('b', 'x'))).resolves.toBe(true);
  });

  it('rate limit is audited', async () => {
    await hit(60, () => ctx('a', 'b', 'getPhoto'));
    await expect(
      guard.canActivate(ctx('a', 'b', 'getPhoto')),
    ).rejects.toBeInstanceOf(ThrottlerException);
    expect(audit.read).toHaveBeenCalledTimes(1);
    expect(audit.read).toHaveBeenCalledWith({
      requestId: 'req-1',
      actorUserId: 'a',
      operation: 'photo',
      scope: 'foreign',
      targetUserId: 'b',
      result: 'rate_limited',
      durationMs: 12,
    });
  });
});
