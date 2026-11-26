import type { FastifyReply, FastifyRequest } from 'fastify';

import { AuthController } from '@/modules/auth/auth.controller';
import { LoginMethod } from '@/modules/auth/auth.constants';
import {
  clearAuthCookies,
  setAuthCookies,
} from '@/modules/auth/utils/auth-cookies';

jest.mock('@/modules/auth/utils/auth-cookies');

/** @nestjs/throttler defines THROTTLER_SKIP but does not re-export it from its index. */
const THROTTLER_SKIP = 'THROTTLER:SKIP';

const UUID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const PAIR = { accessToken: 'a', refreshToken: 'r' };
const CHALLENGE = {
  confirmationRequired: true as const,
  method: LoginMethod.Otp,
  attemptId: UUID,
  expiresInSeconds: 600 as const,
  resendAfterSeconds: 60 as const,
};

describe('AuthController', () => {
  const auth = { login: jest.fn(), refresh: jest.fn() };
  const challenge = { confirm: jest.fn(), resend: jest.fn() };
  const config = { crossSiteCookies: false };
  let reply: { status: jest.Mock };
  let controller: AuthController;

  beforeEach(() => {
    jest.resetAllMocks();
    reply = { status: jest.fn() };
    reply.status.mockReturnValue(reply);
    controller = new AuthController(
      auth as never,
      challenge as never,
      config as never,
    );
  });

  const asReply = () => reply as unknown as FastifyReply;

  describe('login', () => {
    it('sets the cookies and returns no body when tokens are issued', async () => {
      auth.login.mockResolvedValue({ kind: 'tokens', tokens: PAIR });

      const result = await controller.login(
        { email: 'a@b.co', password: 'x' },
        asReply(),
      );

      expect(result).toBeUndefined();
      expect(auth.login).toHaveBeenCalledWith('a@b.co', 'x');
      expect(setAuthCookies).toHaveBeenCalledWith(reply, PAIR, false);
      expect(reply.status).not.toHaveBeenCalled();
    });

    it('answers 202 with the challenge body and sets no cookie', async () => {
      auth.login.mockResolvedValue({ kind: 'challenge', body: CHALLENGE });

      const result = await controller.login(
        { email: 'a@b.co', password: 'x' },
        asReply(),
      );

      expect(reply.status).toHaveBeenCalledWith(202);
      expect(result).toEqual(CHALLENGE);
      expect(setAuthCookies).not.toHaveBeenCalled();
    });

    it('passes the cross-site setting through', async () => {
      config.crossSiteCookies = true;
      auth.login.mockResolvedValue({ kind: 'tokens', tokens: PAIR });

      await controller.login({ email: 'a@b.co', password: 'x' }, asReply());

      expect(setAuthCookies).toHaveBeenCalledWith(reply, PAIR, true);
      config.crossSiteCookies = false;
    });
  });

  describe('confirm', () => {
    it('confirms the otp shape and sets the cookies', async () => {
      challenge.confirm.mockResolvedValue(PAIR);

      const result = await controller.confirm(
        { attemptId: UUID, code: '012345' },
        asReply(),
      );

      expect(result).toBeUndefined();
      expect(challenge.confirm).toHaveBeenCalledWith({
        attemptId: UUID,
        method: LoginMethod.Otp,
        secret: '012345',
      });
      expect(setAuthCookies).toHaveBeenCalledWith(reply, PAIR, false);
    });

    it('confirms the token shape', async () => {
      challenge.confirm.mockResolvedValue(PAIR);

      await controller.confirm(
        { token: `${UUID}.${'A'.repeat(43)}` },
        asReply(),
      );

      expect(challenge.confirm).toHaveBeenCalledWith({
        attemptId: UUID,
        method: LoginMethod.MagicLink,
        secret: 'A'.repeat(43),
      });
    });

    it('sets no cookie when confirmation fails', async () => {
      challenge.confirm.mockRejectedValue(new Error('nope'));

      await expect(
        controller.confirm({ attemptId: UUID, code: '012345' }, asReply()),
      ).rejects.toThrow('nope');
      expect(setAuthCookies).not.toHaveBeenCalled();
    });
  });

  it('resend returns the service body', async () => {
    const body = { ...CHALLENGE, confirmationRequired: undefined };
    challenge.resend.mockResolvedValue(body);

    expect(await controller.resend({ attemptId: UUID })).toBe(body);
    expect(challenge.resend).toHaveBeenCalledWith(UUID);
  });

  describe('refresh', () => {
    it('passes only the refresh cookie, never body or query', async () => {
      auth.refresh.mockResolvedValue(PAIR);
      const req = {
        cookies: { refresh_token: 'from-cookie', access_token: 'acc' },
        body: { refreshToken: 'from-body' },
        query: { refreshToken: 'from-query', refresh_token: 'from-query' },
      } as unknown as FastifyRequest;

      const result = await controller.refresh(req, asReply());

      expect(result).toBeUndefined();
      expect(auth.refresh).toHaveBeenCalledWith('from-cookie');
      expect(setAuthCookies).toHaveBeenCalledWith(reply, PAIR, false);
    });

    it('passes undefined when there is no cookie, even with a body token', async () => {
      auth.refresh.mockResolvedValue(PAIR);
      const req = {
        body: { refreshToken: 'from-body' },
        query: { refreshToken: 'from-query' },
      } as unknown as FastifyRequest;

      await controller.refresh(req, asReply());

      expect(auth.refresh).toHaveBeenCalledWith(undefined);
    });

    it('sets no cookie when refresh fails', async () => {
      auth.refresh.mockRejectedValue(new Error('nope'));

      await expect(
        controller.refresh({ cookies: {} } as FastifyRequest, asReply()),
      ).rejects.toThrow('nope');
      expect(setAuthCookies).not.toHaveBeenCalled();
    });
  });

  it('logout clears both cookies', () => {
    expect(controller.logout(asReply())).toBeUndefined();
    expect(clearAuthCookies).toHaveBeenCalledWith(reply, false);
  });

  describe('throttler isolation (Review Focus #2)', () => {
    it.each(['login', 'confirm', 'resend'] as const)(
      '%s skips the default and registration throttlers, keeps auth',
      (method) => {
        const handler = AuthController.prototype[method];

        expect(Reflect.getMetadata(`${THROTTLER_SKIP}default`, handler)).toBe(
          true,
        );
        expect(
          Reflect.getMetadata(`${THROTTLER_SKIP}registration`, handler),
        ).toBe(true);
        expect(Reflect.getMetadata(`${THROTTLER_SKIP}auth`, handler)).not.toBe(
          true,
        );
      },
    );

    it.each(['login', 'confirm', 'resend'] as const)(
      '%s runs ThrottlerGuard',
      (method) => {
        const guards = Reflect.getMetadata(
          '__guards__',
          AuthController.prototype[method],
        ) as unknown[];

        expect(guards.map((g) => (g as { name: string }).name)).toContain(
          'ThrottlerGuard',
        );
      },
    );

    it.each(['refresh', 'logout'] as const)('%s is not throttled', (method) => {
      expect(
        Reflect.getMetadata('__guards__', AuthController.prototype[method]),
      ).toBeUndefined();
    });
  });
});
