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
  ServiceUnavailableError,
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

    describe('pause measured from the latest attempt, whatever its consumed_reason', () => {
      /** Only a lookup not filtered to open attempts sees the exhausted one. */
      function arrangeExhausted(f: Fixture, sentSecondsAgo: number) {
        const exhausted = openAttempt({
          lastSentAt: ago(sentSecondsAgo),
          attempts: 5,
          consumedReason: ConsumedReason.AttemptsExhausted,
          consumedAt: ago(1),
        });
        f.users.findByIdForUpdate.mockResolvedValue(USER);
        f.attempts.findOne.mockImplementation(
          (arg: { where: Record<string, unknown> }) =>
            Promise.resolve('consumedReason' in arg.where ? null : exhausted),
        );
      }

      it('an attempt exhausted 10 s after sending refuses a new start with 50 s left', async () => {
        const f = createAuthFixture();
        arrangeExhausted(f, 10);

        const error = await rejection(f.challenge.start(USER));

        expect(error).toBeInstanceOf(ResendTooSoonError);
        expect((error as ResendTooSoonError).retryAfterSeconds).toBe(50);
        expect(f.attempts.save).not.toHaveBeenCalled();
        expect(f.attempts.update).not.toHaveBeenCalled();
        expect(f.mailer.send).not.toHaveBeenCalled();
      });

      it('an attempt exhausted 60 s after sending lets a new start through', async () => {
        const f = createAuthFixture();
        arrangeExhausted(f, 60);

        const body = await f.challenge.start(USER);

        expect(body.confirmationRequired).toBe(true);
        expect(f.attempts.save).toHaveBeenCalledTimes(1);
        expect(f.attempts.update).not.toHaveBeenCalled();
        expect(f.mailer.send).toHaveBeenCalledTimes(1);
      });

      it('looks the latest attempt up by user only, newest last_sent_at first', async () => {
        const f = createAuthFixture();
        arrange(f);

        await f.challenge.start(USER);

        const latestLookups = f.attempts.findOne.mock.calls
          .map((c) => (c as unknown[])[0])
          .filter((arg) => !(arg as { lock?: unknown }).lock);
        expect(latestLookups).toEqual([
          { where: { userId: USER.id }, order: { lastSentAt: 'DESC' } },
          { where: { userId: USER.id }, order: { lastSentAt: 'DESC' } },
        ]);
      });

      it('re-checks the latest attempt under the user lock', async () => {
        const f = createAuthFixture();
        f.users.findByIdForUpdate.mockResolvedValue(USER);
        f.attempts.findOne.mockResolvedValueOnce(null).mockResolvedValueOnce(
          openAttempt({
            lastSentAt: ago(10),
            consumedReason: ConsumedReason.AttemptsExhausted,
          }),
        );

        const error = await rejection(f.challenge.start(USER));

        expect(error).toBeInstanceOf(ResendTooSoonError);
        expect((error as ResendTooSoonError).retryAfterSeconds).toBe(50);
        expect(
          f.users.findByIdForUpdate.mock.invocationCallOrder[0],
        ).toBeLessThan(f.attempts.findOne.mock.invocationCallOrder[1]);
        expect(f.attempts.save).not.toHaveBeenCalled();
      });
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

  describe('confirm', () => {
    const CODE = '123456';
    const LINK_SECRET = 'L'.repeat(43);
    const PAIR = { accessToken: 'access-jwt', refreshToken: 'refresh-jwt' };

    function otpHash(code = CODE) {
      return hmacSha256Hex(KEY, `${ATTEMPT_ID}:${code}`);
    }

    /** One shared row: updates are applied to it, like the database would. */
    function arrange(
      f: Fixture,
      overrides: Record<string, unknown> = {},
      user: unknown = USER,
    ) {
      const row: Record<string, unknown> = openAttempt({
        secretHash: otpHash(),
        attempts: 0,
        ...overrides,
      });
      f.attempts.findOne.mockImplementation(() => Promise.resolve({ ...row }));
      f.attempts.update.mockImplementation(
        (_id: string, patch: Record<string, unknown>) => {
          Object.assign(row, patch);
          return Promise.resolve();
        },
      );
      f.users.findByIdForUpdate.mockResolvedValue(user);
      return row;
    }

    const otp = (code: string) => ({
      attemptId: ATTEMPT_ID,
      method: LoginMethod.Otp,
      secret: code,
    });
    const link = (secret: string) => ({
      attemptId: ATTEMPT_ID,
      method: LoginMethod.MagicLink,
      secret,
    });

    function patches(f: Fixture): Record<string, unknown>[] {
      return f.attempts.update.mock.calls.map(
        (c) => (c as unknown[])[1] as Record<string, unknown>,
      );
    }

    it('returns the pair for the correct OTP and marks the attempt confirmed', async () => {
      const f = createAuthFixture();
      arrange(f);

      await expect(f.challenge.confirm(otp(CODE))).resolves.toEqual(PAIR);

      expect(f.tokens.issuePair).toHaveBeenCalledWith(USER.id);
      expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
        consumedReason: ConsumedReason.Confirmed,
        consumedAt: NOW,
      });
    });

    it('rejects an unknown attempt with 400 and takes no lock', async () => {
      const f = createAuthFixture();
      f.attempts.findOne.mockResolvedValue(null);

      await expect(f.challenge.confirm(otp(CODE))).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.users.findByIdForUpdate).not.toHaveBeenCalled();
      expect(f.tokens.issuePair).not.toHaveBeenCalled();
    });

    it('locks the user row before the attempt row', async () => {
      const f = createAuthFixture();
      arrange(f);

      await f.challenge.confirm(otp(CODE));

      const locked = lockedFindOneCalls(f);
      expect(locked).toHaveLength(1);
      expect(
        f.users.findByIdForUpdate.mock.invocationCallOrder[0],
      ).toBeLessThan(f.attempts.findOne.mock.invocationCallOrder[locked[0].i]);
    });

    it('confirms with the correct link secret', async () => {
      const f = createAuthFixture();
      arrange(f, {
        method: LoginMethod.MagicLink,
        secretHash: hmacSha256Hex(KEY, LINK_SECRET),
      });

      await expect(f.challenge.confirm(link(LINK_SECRET))).resolves.toEqual(
        PAIR,
      );
    });

    it('answers 400 for a wrong link secret every time without counting', async () => {
      const f = createAuthFixture();
      arrange(f, {
        method: LoginMethod.MagicLink,
        secretHash: hmacSha256Hex(KEY, LINK_SECRET),
      });

      for (let i = 0; i < 10; i++) {
        await expect(
          f.challenge.confirm(link('W'.repeat(43))),
        ).rejects.toBeInstanceOf(InvalidConfirmationError);
      }
      expect(f.attempts.update).not.toHaveBeenCalled();
      expect(f.tokens.issuePair).not.toHaveBeenCalled();
    });

    it('still confirms an open OTP attempt after the flag and method changed', async () => {
      const f = createAuthFixture({
        config: {
          LOGIN_EMAIL_CONFIRMATION_ENABLED: false,
          LOGIN_EMAIL_CONFIRMATION_METHOD: 'magic_link',
        },
      });
      arrange(f);

      await expect(f.challenge.confirm(otp(CODE))).resolves.toEqual(PAIR);
    });

    it('counts wrong OTPs 1..4 and answers 400 each time', async () => {
      const f = createAuthFixture();
      arrange(f);

      for (let n = 1; n <= 4; n++) {
        await expect(f.challenge.confirm(otp('000000'))).rejects.toBeInstanceOf(
          InvalidConfirmationError,
        );
        expect(patches(f).at(-1)).toEqual({ attempts: n });
      }
    });

    it('exhausts on the 5th wrong OTP with 400, then answers 429 even for the correct code', async () => {
      const f = createAuthFixture();
      arrange(f);

      for (let n = 1; n <= 4; n++) {
        await rejection(f.challenge.confirm(otp('000000')));
      }
      const fifth = await rejection(f.challenge.confirm(otp('000000')));

      expect(fifth).toBeInstanceOf(InvalidConfirmationError);
      expect(patches(f).at(-1)).toEqual({
        attempts: 5,
        consumedReason: ConsumedReason.AttemptsExhausted,
        consumedAt: NOW,
      });
      await expect(f.challenge.confirm(otp(CODE))).rejects.toBeInstanceOf(
        AttemptsExhaustedError,
      );
      expect(f.tokens.issuePair).not.toHaveBeenCalled();
    });

    it('still checks the 5th try: correct after 4 wrong returns the pair', async () => {
      const f = createAuthFixture();
      arrange(f, { attempts: 4 });

      await expect(f.challenge.confirm(otp(CODE))).resolves.toEqual(PAIR);
    });

    it('rejects an expired attempt (600 s) with 400 and no counter change', async () => {
      const f = createAuthFixture();
      arrange(f, { lastSentAt: ago(600) });

      await expect(f.challenge.confirm(otp(CODE))).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.attempts.update).not.toHaveBeenCalled();
    });

    it('accepts at 599 s', async () => {
      const f = createAuthFixture();
      arrange(f, { lastSentAt: ago(599) });

      await expect(f.challenge.confirm(otp(CODE))).resolves.toEqual(PAIR);
    });

    it.each([
      ConsumedReason.Confirmed,
      ConsumedReason.Replaced,
      ConsumedReason.UserInactive,
    ])('rejects a %s attempt with 400', async (reason) => {
      const f = createAuthFixture();
      arrange(f, { consumedReason: reason });

      await expect(f.challenge.confirm(otp(CODE))).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.attempts.update).not.toHaveBeenCalled();
    });

    it.each([
      ['pending', { ...USER, status: UserStatus.Pending }],
      ['missing', null],
    ])(
      'consumes as user_inactive and answers invalid_credentials for a %s user',
      async (_name, user) => {
        const f = createAuthFixture();
        arrange(f, {}, user);

        await expect(f.challenge.confirm(otp(CODE))).rejects.toBeInstanceOf(
          InvalidCredentialsError,
        );
        expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
          consumedReason: ConsumedReason.UserInactive,
          consumedAt: NOW,
        });
        expect(f.tokens.issuePair).not.toHaveBeenCalled();
      },
    );

    it('rejects an OTP-shaped body for a magic-link attempt without updating', async () => {
      const f = createAuthFixture();
      arrange(f, {
        method: LoginMethod.MagicLink,
        secretHash: hmacSha256Hex(KEY, LINK_SECRET),
      });

      await expect(f.challenge.confirm(otp(CODE))).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.attempts.update).not.toHaveBeenCalled();
    });

    it('rejects a link-shaped body for an OTP attempt without updating', async () => {
      const f = createAuthFixture();
      arrange(f);

      await expect(
        f.challenge.confirm(link(LINK_SECRET)),
      ).rejects.toBeInstanceOf(InvalidConfirmationError);
      expect(f.attempts.update).not.toHaveBeenCalled();
    });

    it('propagates a signing failure and never marks the attempt confirmed', async () => {
      const f = createAuthFixture();
      arrange(f);
      f.tokens.issuePair.mockImplementation(() => {
        throw new ServiceUnavailableError();
      });

      await expect(f.challenge.confirm(otp(CODE))).rejects.toBeInstanceOf(
        ServiceUnavailableError,
      );
      expect(f.attempts.update).not.toHaveBeenCalled();
    });

    it('issues the pair before marking the attempt confirmed', async () => {
      const f = createAuthFixture();
      arrange(f);

      await f.challenge.confirm(otp(CODE));

      expect(f.tokens.issuePair.mock.invocationCallOrder[0]).toBeLessThan(
        f.attempts.update.mock.invocationCallOrder[0],
      );
    });
  });
});
