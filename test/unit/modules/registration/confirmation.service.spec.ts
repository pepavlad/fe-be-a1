import { linkFrom, otpFrom } from '../../../utils/mail';
import {
  callArg,
  createFixture,
  sentMail,
} from '../../../utils/registration.fixture';
import { ConfirmationMethod } from '@/modules/registration/registration.constants';
import {
  AttemptsExhaustedError,
  InvalidConfirmationError,
  MailUnavailableError,
  ResendTooSoonError,
} from '@/modules/registration/registration.errors';

jest.mock('typeorm-transactional', () => ({
  Transactional: () => () => undefined,
}));

const NOW = new Date('2026-10-27T10:00:00.000Z');
const ATTEMPT_ID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const SECOND = 1000;
const FIVE_MIN = 5 * 60 * SECOND;
const CODE = '123456';
const TOKEN = 'T'.repeat(43);
const OLD_CODE = '111111';
const OLD_TOKEN = 'O'.repeat(43);

type Fixture = ReturnType<typeof createFixture>;

function arrangeOtpAttempt(
  f: Fixture,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  const attempt = {
    id: ATTEMPT_ID,
    userId: 'user-1',
    method: ConfirmationMethod.Otp,
    secretHash: f.secrets.hashOtp(ATTEMPT_ID, CODE),
    expiresAt: new Date(NOW.getTime() + FIVE_MIN),
    lastSentAt: NOW,
    failedAttempts: 0,
    consumedAt: null,
    ...overrides,
  };
  f.attempts.findOne.mockResolvedValue(attempt);
  f.users.findById.mockResolvedValue({
    id: 'user-1',
    email: 'a@b.co',
    status: 'pending',
  });
  return attempt;
}

function arrangeLinkAttempt(
  f: Fixture,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return arrangeOtpAttempt(f, {
    method: ConfirmationMethod.MagicLink,
    secretHash: f.secrets.hashLinkToken(TOKEN),
    ...overrides,
  });
}

describe('ConfirmationService.confirmOtp', () => {
  beforeEach(() => {
    jest.useFakeTimers().setSystemTime(NOW);
  });

  afterEach(() => jest.useRealTimers());

  const dto = { attemptId: ATTEMPT_ID, code: CODE };

  it('activates the user, assigns the role, consumes the attempt and returns id,email,status', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f);

    const result = await f.confirmation.confirmOtp(dto);

    expect(result).toEqual({
      id: 'user-1',
      email: 'a@b.co',
      status: 'active',
    });
    expect(f.users.activate).toHaveBeenCalledWith('user-1', NOW);
    expect(f.roleAssigner.assignUserRole).toHaveBeenCalledWith('user-1');
    expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
      consumedAt: NOW,
    });
    expect(f.audit.confirmation).toHaveBeenCalledWith('success', {
      attemptId: ATTEMPT_ID,
      userId: 'user-1',
    });
  });

  it('loads the attempt under a pessimistic write lock so parallel guesses cannot exceed the limit', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f);

    await f.confirmation.confirmOtp(dto);

    expect(f.attempts.findOne).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { id: ATTEMPT_ID },
        lock: { mode: 'pessimistic_write' },
      }),
    );
  });

  it('works without an RBAC module', async () => {
    const f = createFixture({ withRoleAssigner: false });
    arrangeOtpAttempt(f);

    await expect(f.confirmation.confirmOtp(dto)).resolves.toMatchObject({
      status: 'active',
    });
  });

  it('works regardless of the registration confirmation flag', async () => {
    const f = createFixture({
      config: { REGISTRATION_CONFIRMATION_ENABLED: false },
    });
    arrangeOtpAttempt(f);

    await expect(f.confirmation.confirmOtp(dto)).resolves.toMatchObject({
      status: 'active',
    });
  });

  it('the 5th attempt can still succeed', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f, { failedAttempts: 4 });

    await expect(f.confirmation.confirmOtp(dto)).resolves.toMatchObject({
      status: 'active',
    });
  });

  it('a wrong code counts the attempt and keeps it alive before the limit', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f, { failedAttempts: 1 });

    await expect(
      f.confirmation.confirmOtp({ attemptId: ATTEMPT_ID, code: '000000' }),
    ).rejects.toBeInstanceOf(InvalidConfirmationError);

    expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
      failedAttempts: 2,
      consumedAt: null,
    });
    expect(f.users.activate).not.toHaveBeenCalled();
    expect(f.roleAssigner.assignUserRole).not.toHaveBeenCalled();
  });

  it('the 5th wrong code is an invalid code and burns the attempt', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f, { failedAttempts: 4 });

    await expect(
      f.confirmation.confirmOtp({ attemptId: ATTEMPT_ID, code: '000000' }),
    ).rejects.toBeInstanceOf(InvalidConfirmationError);

    expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
      failedAttempts: 5,
      consumedAt: NOW,
    });
  });

  it('after the limit even the correct code is rejected as exhausted', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f, { failedAttempts: 5, consumedAt: NOW });

    await expect(f.confirmation.confirmOtp(dto)).rejects.toBeInstanceOf(
      AttemptsExhaustedError,
    );

    expect(f.users.activate).not.toHaveBeenCalled();
  });

  it('rejects at exactly expiresAt and accepts 1 ms before', async () => {
    const expired = createFixture();
    arrangeOtpAttempt(expired, { expiresAt: NOW });
    await expect(expired.confirmation.confirmOtp(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );

    const alive = createFixture();
    arrangeOtpAttempt(alive, { expiresAt: new Date(NOW.getTime() + 1) });
    await expect(alive.confirmation.confirmOtp(dto)).resolves.toMatchObject({
      status: 'active',
    });
  });

  it('an expired attempt does not burn a try', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f, { expiresAt: NOW });

    await expect(f.confirmation.confirmOtp(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );

    expect(f.attempts.update).not.toHaveBeenCalled();
  });

  it.each([
    ['unknown attempt', null],
    [
      'link attempt',
      { method: ConfirmationMethod.MagicLink, consumedAt: null },
    ],
  ])('rejects %s as invalid', async (_name, attempt) => {
    const f = createFixture();
    arrangeOtpAttempt(f);
    f.attempts.findOne.mockResolvedValue(
      attempt === null
        ? null
        : {
            id: ATTEMPT_ID,
            userId: 'user-1',
            secretHash: 'x',
            expiresAt: new Date(NOW.getTime() + FIVE_MIN),
            failedAttempts: 0,
            ...attempt,
          },
    );

    await expect(f.confirmation.confirmOtp(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );
  });

  it('rejects an already consumed attempt', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f, { consumedAt: NOW });

    await expect(f.confirmation.confirmOtp(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );
  });

  it('rejects when the user is already active', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f);
    f.users.findById.mockResolvedValue({
      id: 'user-1',
      email: 'a@b.co',
      status: 'active',
    });

    await expect(f.confirmation.confirmOtp(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );
    expect(f.roleAssigner.assignUserRole).not.toHaveBeenCalled();
  });

  it('audits a failure with the reason and never logs the code', async () => {
    const f = createFixture();
    arrangeOtpAttempt(f, { failedAttempts: 5, consumedAt: NOW });

    await expect(f.confirmation.confirmOtp(dto)).rejects.toBeInstanceOf(
      AttemptsExhaustedError,
    );

    expect(f.audit.confirmation).toHaveBeenCalledWith('failure', {
      attemptId: ATTEMPT_ID,
      reason: 'ATTEMPTS_EXHAUSTED',
    });
    expect(JSON.stringify(f.audit.confirmation.mock.calls)).not.toContain(CODE);
  });
});

describe('ConfirmationService.confirmLink', () => {
  beforeEach(() => {
    jest.useFakeTimers().setSystemTime(NOW);
  });

  afterEach(() => jest.useRealTimers());

  const dto = { token: TOKEN };

  it('looks the attempt up by the HMAC of the token under a write lock', async () => {
    const f = createFixture();
    arrangeLinkAttempt(f);

    await f.confirmation.confirmLink(dto);

    expect(f.attempts.findOne).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          secretHash: f.secrets.hashLinkToken(TOKEN),
          method: ConfirmationMethod.MagicLink,
        },
        lock: { mode: 'pessimistic_write' },
      }),
    );
  });

  it('activates the user and consumes the token', async () => {
    const f = createFixture();
    arrangeLinkAttempt(f);

    const result = await f.confirmation.confirmLink(dto);

    expect(result).toEqual({
      id: 'user-1',
      email: 'a@b.co',
      status: 'active',
    });
    expect(f.users.activate).toHaveBeenCalledWith('user-1', NOW);
    expect(f.roleAssigner.assignUserRole).toHaveBeenCalledWith('user-1');
    expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
      consumedAt: NOW,
    });
  });

  it('is one-time: a consumed token is invalid', async () => {
    const f = createFixture();
    arrangeLinkAttempt(f, { consumedAt: NOW });

    await expect(f.confirmation.confirmLink(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );
  });

  it('rejects an unknown token', async () => {
    const f = createFixture();
    f.attempts.findOne.mockResolvedValue(null);

    await expect(f.confirmation.confirmLink(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );
  });

  it('rejects an expired token (boundary inclusive)', async () => {
    const f = createFixture();
    arrangeLinkAttempt(f, { expiresAt: NOW });

    await expect(f.confirmation.confirmLink(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );
  });

  it('rejects when the found attempt is an otp attempt', async () => {
    const f = createFixture();
    arrangeLinkAttempt(f, { method: ConfirmationMethod.Otp });

    await expect(f.confirmation.confirmLink(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );
  });

  it('works regardless of the registration confirmation flag', async () => {
    const f = createFixture({
      config: { REGISTRATION_CONFIRMATION_ENABLED: false },
    });
    arrangeLinkAttempt(f);

    await expect(f.confirmation.confirmLink(dto)).resolves.toMatchObject({
      status: 'active',
    });
  });

  it('audits success and failure without the token', async () => {
    const f = createFixture();
    arrangeLinkAttempt(f);
    await f.confirmation.confirmLink(dto);

    arrangeLinkAttempt(f, { consumedAt: NOW });
    await expect(f.confirmation.confirmLink(dto)).rejects.toBeInstanceOf(
      InvalidConfirmationError,
    );

    expect(f.audit.confirmation).toHaveBeenCalledTimes(2);
    expect(f.audit.confirmation).toHaveBeenNthCalledWith(
      1,
      'success',
      expect.any(Object),
    );
    expect(f.audit.confirmation).toHaveBeenNthCalledWith(
      2,
      'failure',
      expect.objectContaining({ reason: 'INVALID_CONFIRMATION' }),
    );
    expect(JSON.stringify(f.audit.confirmation.mock.calls)).not.toContain(
      TOKEN,
    );
  });
});

function arrangeResend(
  f: Fixture,
  overrides: Record<string, unknown> = {},
  user: Record<string, unknown> = {},
): void {
  f.users.findByEmail.mockResolvedValue({
    id: 'user-1',
    email: 'p@x.io',
    status: 'pending',
    ...user,
  });
  f.attempts.findOne.mockResolvedValue({
    id: ATTEMPT_ID,
    userId: 'user-1',
    method: ConfirmationMethod.Otp,
    secretHash: f.secrets.hashOtp(ATTEMPT_ID, OLD_CODE),
    expiresAt: new Date(NOW.getTime() + 60 * SECOND),
    lastSentAt: new Date(NOW.getTime() - 61 * SECOND),
    failedAttempts: 3,
    consumedAt: null,
    ...overrides,
  });
}

describe('ConfirmationService.resend', () => {
  beforeEach(() => {
    jest.useFakeTimers().setSystemTime(NOW);
  });

  afterEach(() => jest.useRealTimers());

  const dto = { email: 'p@x.io' };

  describe('otp', () => {
    it('replaces the code, restarts the ttl, zeroes the counter and answers 202-shaped body', async () => {
      const f = createFixture();
      arrangeResend(f);

      const body = await f.confirmation.resend(dto);

      const mail = sentMail(f);
      const code = otpFrom(mail.text);
      expect(code).toMatch(/^\d{6}$/);
      expect(mail.to).toBe('p@x.io');
      expect(f.attempts.update).toHaveBeenCalledWith(ATTEMPT_ID, {
        secretHash: f.secrets.hashOtp(ATTEMPT_ID, code),
        expiresAt: new Date(NOW.getTime() + 600 * SECOND),
        lastSentAt: NOW,
        failedAttempts: 0,
        consumedAt: null,
      });
      expect(body).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId: ATTEMPT_ID,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(JSON.stringify(body)).not.toContain(code);
    });

    it('the old code no longer matches the stored hash', async () => {
      const f = createFixture();
      arrangeResend(f);

      await f.confirmation.resend(dto);

      const stored = callArg<{ secretHash: string }>(
        f.attempts.update,
        1,
      ).secretHash;
      expect(stored).not.toBe(f.secrets.hashOtp(ATTEMPT_ID, OLD_CODE));
    });

    it('re-arms an exhausted attempt (5 failures, consumed)', async () => {
      const f = createFixture();
      arrangeResend(f, { failedAttempts: 5, consumedAt: NOW });

      await f.confirmation.resend(dto);

      expect(f.attempts.update).toHaveBeenCalledWith(
        ATTEMPT_ID,
        expect.objectContaining({ failedAttempts: 0, consumedAt: null }),
      );
    });
  });

  describe('magic link', () => {
    it('replaces the token: new hash stored, old token dead, link mailed', async () => {
      const f = createFixture();
      arrangeResend(f, {
        method: ConfirmationMethod.MagicLink,
        secretHash: f.secrets.hashLinkToken(OLD_TOKEN),
      });

      const body = await f.confirmation.resend(dto);

      const url = linkFrom(sentMail(f).text);
      const token = url.searchParams.get('token') as string;
      expect(token).not.toBe(OLD_TOKEN);
      const stored = callArg<{ secretHash: string }>(
        f.attempts.update,
        1,
      ).secretHash;
      expect(stored).toBe(f.secrets.hashLinkToken(token));
      expect(stored).not.toBe(f.secrets.hashLinkToken(OLD_TOKEN));
      expect(body).toMatchObject({ method: 'magic_link' });
      expect(JSON.stringify(body)).not.toContain(token);
    });
  });

  describe('cooldown', () => {
    it('rejects within 60 seconds and tells how long to wait', async () => {
      const f = createFixture();
      arrangeResend(f, { lastSentAt: new Date(NOW.getTime() - 59 * SECOND) });

      const error = await f.confirmation.resend(dto).catch((e: unknown) => e);

      expect(error).toBeInstanceOf(ResendTooSoonError);
      expect((error as ResendTooSoonError).retryAfterSeconds).toBe(1);
      expect(f.attempts.update).not.toHaveBeenCalled();
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('allows at exactly 60 seconds', async () => {
      const f = createFixture();
      arrangeResend(f, { lastSentAt: new Date(NOW.getTime() - 60 * SECOND) });

      await expect(f.confirmation.resend(dto)).resolves.toMatchObject({
        confirmationRequired: true,
      });
    });

    it('loads the attempt under a write lock so parallel resends cannot both pass the cooldown', async () => {
      const f = createFixture();
      arrangeResend(f);

      await f.confirmation.resend(dto);

      expect(f.attempts.findOne).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { userId: 'user-1' },
          lock: { mode: 'pessimistic_write' },
        }),
      );
    });
  });

  describe('already issued attempts live on', () => {
    it('uses the method stored on the attempt, not the current config', async () => {
      const f = createFixture({
        config: { REGISTRATION_CONFIRMATION_METHOD: 'magic_link' },
      });
      arrangeResend(f); // attempt is otp

      await f.confirmation.resend(dto);

      expect(f.mailer.send).toHaveBeenCalledTimes(1);
      expect(sentMail(f).text).not.toMatch(/https?:\/\//);
    });

    it('works while the registration confirmation flag is off', async () => {
      const f = createFixture({
        config: { REGISTRATION_CONFIRMATION_ENABLED: false },
      });
      arrangeResend(f);

      await expect(f.confirmation.resend(dto)).resolves.toMatchObject({
        confirmationRequired: true,
      });
    });
  });

  describe('rejections', () => {
    it('unknown email', async () => {
      const f = createFixture();
      f.users.findByEmail.mockResolvedValue(null);

      await expect(f.confirmation.resend(dto)).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('already active user', async () => {
      const f = createFixture();
      arrangeResend(f, {}, { status: 'active' });

      await expect(f.confirmation.resend(dto)).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('pending user without an attempt', async () => {
      const f = createFixture();
      arrangeResend(f);
      f.attempts.findOne.mockResolvedValue(null);

      await expect(f.confirmation.resend(dto)).rejects.toBeInstanceOf(
        InvalidConfirmationError,
      );
    });
  });

  it('normalizes the email', async () => {
    const f = createFixture();
    arrangeResend(f);

    await f.confirmation.resend({ email: ' P@X.io ' });

    expect(f.users.findByEmail).toHaveBeenCalledWith('p@x.io');
  });

  it('answers 503 when the mail transport fails, keeping the re-armed attempt', async () => {
    const f = createFixture();
    arrangeResend(f);
    f.mailer.send.mockRejectedValue(new Error('smtp down'));

    await expect(f.confirmation.resend(dto)).rejects.toBeInstanceOf(
      MailUnavailableError,
    );

    expect(f.attempts.update).toHaveBeenCalled();
    expect(f.audit.confirmationSendFailed).toHaveBeenCalledWith({
      userId: 'user-1',
      method: 'otp',
    });
  });

  it('audits the send without the secret', async () => {
    const f = createFixture();
    arrangeResend(f);

    await f.confirmation.resend(dto);

    const code = otpFrom(sentMail(f).text);
    expect(f.audit.confirmationSent).toHaveBeenCalledWith({
      userId: 'user-1',
      method: 'otp',
    });
    expect(JSON.stringify(f.audit.confirmationSent.mock.calls)).not.toContain(
      code,
    );
  });
});
