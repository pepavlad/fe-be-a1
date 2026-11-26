import { HttpException, Logger } from '@nestjs/common';
import { IsNull } from 'typeorm';

import { createAuthFixture, sentMail } from '../../../utils/auth.fixture';
import { linkFrom, otpFrom } from '../../../utils/mail';
import { ConsumedReason, LoginMethod } from '@/modules/auth/auth.constants';
import {
  AttemptsExhaustedError,
  InvalidConfirmationError,
  InvalidCredentialsError,
  MailUnavailableError,
  ResendTooSoonError,
} from '@/modules/auth/auth.errors';
import { hmacSha256Hex } from '@/core/crypto/secrets';
import { UserStatus } from '@/modules/users/users.types';

jest.mock('typeorm-transactional', () => ({
  Transactional: () => () => undefined,
}));

const NOW = new Date('2026-11-26T10:00:00.000Z');
const SECOND = 1000;
const ATTEMPT_ID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const KEY = 'k'.repeat(32);
const USER = {
  id: 'user-1',
  email: 'a@example.com',
  status: UserStatus.Active,
  activatedAt: NOW,
};

type Fixture = ReturnType<typeof createAuthFixture>;

function openAttempt(overrides: Record<string, unknown> = {}) {
  return {
    id: ATTEMPT_ID,
    userId: USER.id,
    method: LoginMethod.Otp,
    secretHash: 'old-hash',
    lastSentAt: NOW,
    attempts: 3,
    consumedReason: null,
    consumedAt: null,
    ...overrides,
  };
}

function ago(seconds: number): Date {
  return new Date(NOW.getTime() - seconds * SECOND);
}

async function rejection(promise: Promise<unknown>): Promise<HttpException> {
  try {
    await promise;
  } catch (error) {
    return error as HttpException;
  }
  throw new Error('expected a rejection');
}

function lockedFindOneCalls(f: Fixture) {
  return f.attempts.findOne.mock.calls
    .map((c, i) => ({ arg: (c as unknown[])[0] as { lock?: unknown }, i }))
    .filter((c) => c.arg.lock);
}

describe('LoginChallengeService', () => {
  beforeEach(() => {
    jest.useFakeTimers().setSystemTime(NOW);
    logError = jest.spyOn(Logger.prototype, 'error').mockImplementation();
  });
  let logError: jest.SpyInstance;

  /** The one logged line, which must carry the failure message but never the secret. */
  function expectLoggedWithoutSecret(f: Fixture): void {
    const secret = otpFrom(sentMail(f).text);
    const logged = logError.mock.calls
      .map((c) => String((c as unknown[])[0]))
      .join('\n');
    expect(logError).toHaveBeenCalledTimes(1);
    expect(logged).toContain('smtp down');
    expect(logged).not.toContain(secret);
  }

  afterEach(() => {
    logError.mockRestore();
    jest.useRealTimers();
  });

  describe('start', () => {
    function arrange(f: Fixture, existing: unknown = null) {
      f.users.findByIdForUpdate.mockResolvedValue(USER);
      f.attempts.findOne.mockResolvedValue(existing);
    }

    it('sends an OTP and stores only its attempt-bound HMAC', async () => {
      const f = createAuthFixture();
      arrange(f);

      const body = await f.challenge.start(USER);

      const saved = f.attempts.save.mock.calls[0][0] as Record<string, unknown>;
      const code = otpFrom(sentMail(f).text);
      expect(body).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId: saved.id,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(saved.secretHash).toBe(
        hmacSha256Hex(KEY, `${String(saved.id)}:${code}`),
      );
      expect(saved).toMatchObject({
        userId: USER.id,
        method: 'otp',
        lastSentAt: NOW,
        attempts: 0,
      });
      expect(JSON.stringify(body)).not.toContain(code);
      expect(sentMail(f).to).toBe(USER.email);
    });

    it('sends mail only after the attempt is saved', async () => {
      const f = createAuthFixture();
      arrange(f);

      await f.challenge.start(USER);

      expect(f.attempts.save.mock.invocationCallOrder[0]).toBeLessThan(
        f.mailer.send.mock.invocationCallOrder[0],
      );
    });

    it('sends a magic link with the secret in the fragment', async () => {
      const f = createAuthFixture({
        config: { LOGIN_EMAIL_CONFIRMATION_METHOD: 'magic_link' },
      });
      arrange(f);

      const body = await f.challenge.start(USER);

      const url = linkFrom(sentMail(f).text);
      expect(url.search).toBe('');
      expect(url.origin + url.pathname).toBe(
        'https://app.example.com/confirm-login',
      );
      expect(url.hash).toMatch(
        new RegExp(`^#token=${body.attemptId}\\.[A-Za-z0-9_-]{43}$`),
      );
      const secret = url.hash.split('.')[1];
      const saved = f.attempts.save.mock.calls[0][0] as Record<string, unknown>;
      expect(saved.secretHash).toBe(hmacSha256Hex(KEY, secret));
      expect(body.method).toBe('magic_link');
    });

    it('refuses within 60 s of the open attempt without writing or mailing', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(59) }));

      const error = await rejection(f.challenge.start(USER));

      expect(error).toBeInstanceOf(ResendTooSoonError);
      expect((error as ResendTooSoonError).retryAfterSeconds).toBe(1);
      expect(f.attempts.save).not.toHaveBeenCalled();
      expect(f.attempts.update).not.toHaveBeenCalled();
      expect(f.mailer.send).not.toHaveBeenCalled();
      expect(f.users.findByIdForUpdate).not.toHaveBeenCalled();
    });

    it('replaces the open attempt at exactly 60 s', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(60) }));

      await f.challenge.start(USER);

      expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
        consumedReason: ConsumedReason.Replaced,
        consumedAt: NOW,
      });
      expect(f.attempts.save).toHaveBeenCalledTimes(1);
    });

    it('re-checks the pause under the lock', async () => {
      const f = createAuthFixture();
      f.users.findByIdForUpdate.mockResolvedValue(USER);
      f.attempts.findOne
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(openAttempt({ lastSentAt: ago(10) }));

      const error = await rejection(f.challenge.start(USER));

      expect(error).toBeInstanceOf(ResendTooSoonError);
      expect((error as ResendTooSoonError).retryAfterSeconds).toBe(50);
      expect(f.attempts.save).not.toHaveBeenCalled();
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('answers invalid_credentials when the locked user is blocked', async () => {
      const f = createAuthFixture();
      f.users.findByIdForUpdate.mockResolvedValue({
        ...USER,
        status: UserStatus.Blocked,
      });
      f.attempts.findOne.mockResolvedValue(null);

      await expect(f.challenge.start(USER)).rejects.toBeInstanceOf(
        InvalidCredentialsError,
      );
      expect(f.attempts.save).not.toHaveBeenCalled();
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('answers invalid_credentials when the user vanished', async () => {
      const f = createAuthFixture();
      f.users.findByIdForUpdate.mockResolvedValue(null);
      f.attempts.findOne.mockResolvedValue(null);

      await expect(f.challenge.start(USER)).rejects.toBeInstanceOf(
        InvalidCredentialsError,
      );
    });

    it('locks the user row before the attempt row', async () => {
      const f = createAuthFixture();
      arrange(f);

      await f.challenge.start(USER);

      const locked = lockedFindOneCalls(f);
      expect(locked).toHaveLength(1);
      expect(locked[0].arg).toMatchObject({
        where: { userId: USER.id, consumedReason: IsNull() },
      });
      expect(
        f.users.findByIdForUpdate.mock.invocationCallOrder[0],
      ).toBeLessThan(f.attempts.findOne.mock.invocationCallOrder[locked[0].i]);
    });

    it('reports mail failure with the attempt id but no secret', async () => {
      const f = createAuthFixture();
      arrange(f);
      f.mailer.send.mockRejectedValue(new Error('smtp down'));

      const error = await rejection(f.challenge.start(USER));

      expect(error).toBeInstanceOf(MailUnavailableError);
      const saved = f.attempts.save.mock.calls[0][0] as Record<string, unknown>;
      expect(error.getResponse()).toMatchObject({
        confirmationRequired: true,
        method: 'otp',
        attemptId: saved.id,
        retryAfterSeconds: 60,
      });
      const json = JSON.stringify(error.getResponse());
      expect(json).not.toContain(String(saved.secretHash));
      expect(json).not.toMatch(/\b\d{6}\b/);
      expectLoggedWithoutSecret(f);
    });
  });

  describe('resend', () => {
    function arrange(f: Fixture, attempt: unknown, user: unknown = USER) {
      f.attempts.findOne.mockResolvedValue(attempt);
      f.users.findByIdForUpdate.mockResolvedValue(user);
    }

    it('rejects an unknown attempt id', async () => {
      const f = createAuthFixture();
      arrange(f, null);

      await expect(f.challenge.resend(ATTEMPT_ID)).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it.each([
      ConsumedReason.Replaced,
      ConsumedReason.Confirmed,
      ConsumedReason.UserInactive,
    ])('rejects a %s attempt with 400', async (reason) => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ consumedReason: reason, lastSentAt: ago(300) }));

      await expect(f.challenge.resend(ATTEMPT_ID)).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.attempts.update).not.toHaveBeenCalled();
    });

    it('answers attempts_exhausted for an exhausted attempt', async () => {
      const f = createAuthFixture();
      arrange(
        f,
        openAttempt({
          consumedReason: ConsumedReason.AttemptsExhausted,
          lastSentAt: ago(300),
        }),
      );

      await expect(f.challenge.resend(ATTEMPT_ID)).rejects.toBeInstanceOf(
        AttemptsExhaustedError,
      );
    });

    it('answers 429 with the remaining seconds 30 s after the send', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(30) }));

      const error = await rejection(f.challenge.resend(ATTEMPT_ID));

      expect(error).toBeInstanceOf(ResendTooSoonError);
      expect((error as ResendTooSoonError).retryAfterSeconds).toBe(30);
      expect(f.attempts.update).not.toHaveBeenCalled();
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('re-arms an expired attempt with a new secret and zero tries', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(11 * 60) }));

      const body = await f.challenge.resend(ATTEMPT_ID);

      expect(body).toEqual({
        method: 'otp',
        attemptId: ATTEMPT_ID,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      const patch = (f.attempts.update.mock.calls[0] as unknown[])[1] as Record<
        string,
        unknown
      >;
      const code = otpFrom(sentMail(f).text);
      expect((f.attempts.update.mock.calls[0] as unknown[])[0]).toBe(
        ATTEMPT_ID,
      );
      expect(patch).toMatchObject({ attempts: 0, lastSentAt: NOW });
      expect(patch.secretHash).toBe(
        hmacSha256Hex(KEY, `${ATTEMPT_ID}:${code}`),
      );
      expect(patch.secretHash).not.toBe('old-hash');
      expect(JSON.stringify(body)).not.toContain(code);
    });

    it('keeps the attempt method after the config switched to another one', async () => {
      const f = createAuthFixture({
        config: {
          LOGIN_EMAIL_CONFIRMATION_ENABLED: false,
          LOGIN_EMAIL_CONFIRMATION_METHOD: 'magic_link',
        },
      });
      arrange(f, openAttempt({ lastSentAt: ago(120) }));

      const body = await f.challenge.resend(ATTEMPT_ID);

      expect(body.method).toBe('otp');
      expect(otpFrom(sentMail(f).text)).toMatch(/^\d{6}$/);
    });

    it('resends a magic link for a magic-link attempt', async () => {
      const f = createAuthFixture();
      arrange(
        f,
        openAttempt({ method: LoginMethod.MagicLink, lastSentAt: ago(120) }),
      );

      await f.challenge.resend(ATTEMPT_ID);

      const url = linkFrom(sentMail(f).text);
      expect(url.hash).toMatch(
        new RegExp(`^#token=${ATTEMPT_ID}\\.[A-Za-z0-9_-]{43}$`),
      );
    });

    it('consumes the attempt as user_inactive and answers invalid_credentials', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(120) }), {
        ...USER,
        status: UserStatus.Deleting,
      });

      await expect(f.challenge.resend(ATTEMPT_ID)).rejects.toBeInstanceOf(
        InvalidCredentialsError,
      );
      expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
        consumedReason: ConsumedReason.UserInactive,
        consumedAt: NOW,
      });
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('consumes the attempt as user_inactive when the user is gone', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(120) }), null);

      await expect(f.challenge.resend(ATTEMPT_ID)).rejects.toBeInstanceOf(
        InvalidCredentialsError,
      );
      expect(f.attempts.update).toHaveBeenCalledWith(
        ATTEMPT_ID,
        expect.objectContaining({
          consumedReason: ConsumedReason.UserInactive,
        }),
      );
    });

    it('keeps the new hash saved when the mail fails', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(120) }));
      f.mailer.send.mockRejectedValue(new Error('smtp down'));

      const error = await rejection(f.challenge.resend(ATTEMPT_ID));

      expect(error).toBeInstanceOf(MailUnavailableError);
      expect(f.attempts.update).toHaveBeenCalledTimes(1);
      expect(error.getResponse()).not.toHaveProperty('attemptId');
      expectLoggedWithoutSecret(f);
    });

    it('locks the user row before the attempt row', async () => {
      const f = createAuthFixture();
      arrange(f, openAttempt({ lastSentAt: ago(120) }));

      await f.challenge.resend(ATTEMPT_ID);

      const locked = lockedFindOneCalls(f);
      expect(locked).toHaveLength(1);
      expect(
        f.users.findByIdForUpdate.mock.invocationCallOrder[0],
      ).toBeLessThan(f.attempts.findOne.mock.invocationCallOrder[locked[0].i]);
    });
  });
});
