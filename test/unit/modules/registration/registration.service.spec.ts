import { UserEmailTakenError } from '@/modules/users/users.errors';

import { linkFrom, otpFrom } from '../../../utils/mail';
import { createFixture, sentMail } from '../../../utils/registration.fixture';
import {
  EmailTakenError,
  MailUnavailableError,
} from '@/modules/registration/registration.errors';
import { ConfirmationMethod } from '@/modules/registration/registration.constants';

// The decorator needs a live DataSource; unit tests exercise the logic only.
jest.mock('typeorm-transactional', () => ({
  Transactional: () => () => undefined,
}));

const NOW = new Date('2026-10-27T10:00:00.000Z');
const DTO = { email: '  A@B.Co ', password: ' abcdefg1' };

describe('RegistrationService.register', () => {
  beforeEach(() => {
    jest.useFakeTimers().setSystemTime(NOW);
  });

  afterEach(() => jest.useRealTimers());

  describe('confirmation disabled', () => {
    it('creates an active user, hashes the password and returns 201 with exactly id,email,status', async () => {
      const f = createFixture();

      const result = await f.service.register(DTO);

      expect(f.hasher.hash).toHaveBeenCalledWith(' abcdefg1');
      expect(f.users.create).toHaveBeenCalledWith(
        expect.objectContaining({
          email: 'a@b.co',
          passwordHash: 'hashed: abcdefg1',
          status: 'active',
          activatedAt: NOW,
        }),
      );
      expect(result.status).toBe(201);
      expect(Object.keys(result.body).sort()).toEqual([
        'email',
        'id',
        'status',
      ]);
      expect(result.body).toEqual({
        id: 'user-1',
        email: 'a@b.co',
        status: 'active',
      });
      expect(f.attempts.save).not.toHaveBeenCalled();
      expect(f.mailer.send).not.toHaveBeenCalled();
    });

    it('assigns the user role when an RBAC module is connected', async () => {
      const f = createFixture();

      await f.service.register(DTO);

      expect(f.roleAssigner.assignUserRole).toHaveBeenCalledWith('user-1');
    });

    it('skips role assignment when no RBAC module is connected', async () => {
      const f = createFixture({ withRoleAssigner: false });

      await expect(f.service.register(DTO)).resolves.toMatchObject({
        status: 201,
      });
    });
  });

  describe('confirmation enabled', () => {
    it('otp: creates a pending user without role, stores only the code hash and mails the code', async () => {
      const f = createFixture({
        config: { REGISTRATION_CONFIRMATION_ENABLED: true },
      });

      const result = await f.service.register(DTO);

      expect(f.users.create).toHaveBeenCalledWith(
        expect.objectContaining({ status: 'pending', activatedAt: null }),
      );
      expect(f.roleAssigner.assignUserRole).not.toHaveBeenCalled();

      const mail = sentMail(f);
      const code = otpFrom(mail.text);
      expect(mail.to).toBe('a@b.co');
      expect(code).toMatch(/^\d{6}$/);

      const stored = f.attempts.save.mock.calls[0][0] as {
        id: string;
        userId: string;
        method: string;
        secretHash: string;
        expiresAt: Date;
        lastSentAt: Date;
        failedAttempts: number;
        consumedAt: Date | null;
      };
      expect(stored).toMatchObject({
        userId: 'user-1',
        method: 'otp',
        failedAttempts: 0,
        consumedAt: null,
        lastSentAt: NOW,
        expiresAt: new Date(NOW.getTime() + 600_000),
      });
      expect(stored.secretHash).toBe(f.secrets.hashOtp(stored.id, code));
      expect(stored.secretHash).not.toContain(code);

      expect(result).toEqual({
        status: 202,
        body: {
          confirmationRequired: true,
          method: 'otp',
          attemptId: stored.id,
          expiresInSeconds: 600,
          resendAfterSeconds: 60,
        },
      });
      expect(JSON.stringify(result)).not.toContain(code);
    });

    it('magic_link: mails a link carrying the token and stores only its hash', async () => {
      const f = createFixture({
        config: {
          REGISTRATION_CONFIRMATION_ENABLED: true,
          REGISTRATION_CONFIRMATION_METHOD: ConfirmationMethod.MagicLink,
        },
      });

      const result = await f.service.register(DTO);

      const mail = sentMail(f);
      expect(mail.to).toBe('a@b.co');
      const url = linkFrom(mail.text);
      expect(
        url.href.startsWith('https://app.example.com/confirm?token='),
      ).toBe(true);
      const token = url.searchParams.get('token') as string;
      expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);

      const stored = f.attempts.save.mock.calls[0][0] as {
        method: string;
        secretHash: string;
      };
      expect(stored.method).toBe('magic_link');
      expect(stored.secretHash).toBe(f.secrets.hashLinkToken(token));
      expect(stored.secretHash).not.toContain(token);
      expect(result.status).toBe(202);
      expect(JSON.stringify(result)).not.toContain(token);
      expect(f.mailer.send).toHaveBeenCalledTimes(1);
    });

    it('keeps an existing query string of the link base url', async () => {
      const f = createFixture({
        config: {
          REGISTRATION_CONFIRMATION_ENABLED: true,
          REGISTRATION_CONFIRMATION_METHOD: ConfirmationMethod.MagicLink,
          CONFIRMATION_LINK_BASE_URL: 'https://app.example.com/c?lang=ru',
        },
      });

      await f.service.register(DTO);

      const url = linkFrom(sentMail(f).text);
      expect(url.searchParams.get('lang')).toBe('ru');
      expect(url.searchParams.get('token')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    });

    it('uses one method for secret, mail and response even if the config changes mid-request', async () => {
      const f = createFixture({
        config: { REGISTRATION_CONFIRMATION_ENABLED: true },
      });
      let methodReads = 0;
      f.config.get.mockImplementation((key: string) =>
        key === 'REGISTRATION_CONFIRMATION_METHOD'
          ? methodReads++ === 0
            ? 'otp'
            : 'magic_link'
          : f.configValues[key],
      );

      const result = await f.service.register(DTO);

      expect(f.mailer.send).toHaveBeenCalledTimes(1);
      expect(otpFrom(sentMail(f).text)).toMatch(/^\d{6}$/);
      expect(sentMail(f).text).not.toMatch(/https?:\/\//);
      expect(result.body).toMatchObject({ method: 'otp' });
    });

    it('reads the flag on every call, not once at construction', async () => {
      const f = createFixture();

      await f.service.register(DTO);
      f.configValues.REGISTRATION_CONFIRMATION_ENABLED = true;
      const second = await f.service.register({ ...DTO, email: 'c@d.co' });

      expect(second.status).toBe(202);
    });
  });

  describe('duplicates and normalization', () => {
    it('normalizes the email before the lookup and before saving', async () => {
      const f = createFixture();

      await f.service.register({
        email: '  User+Tag@Example.COM ',
        password: 'abcdefg1',
      });

      expect(f.users.existsByEmail).toHaveBeenCalledWith(
        'user+tag@example.com',
      );
      expect(f.users.create).toHaveBeenCalledWith(
        expect.objectContaining({ email: 'user+tag@example.com' }),
      );
    });

    it('rejects with 409 when the email exists, whatever the status of that user (pending included)', async () => {
      const f = createFixture();
      f.users.existsByEmail.mockResolvedValue(true);

      await expect(f.service.register(DTO)).rejects.toBeInstanceOf(
        EmailTakenError,
      );

      // The check is by email only, so a pending account still owns its address.
      expect(f.users.existsByEmail).toHaveBeenCalledWith('a@b.co');
      expect(f.users.create).not.toHaveBeenCalled();
      expect(f.hasher.hash).not.toHaveBeenCalled();
    });

    it('maps the users module email-taken error from a concurrent registration to 409, not 500', async () => {
      const f = createFixture();
      f.users.create.mockRejectedValue(new UserEmailTakenError());

      await expect(f.service.register(DTO)).rejects.toBeInstanceOf(
        EmailTakenError,
      );
    });

    it('rethrows unknown database errors untouched', async () => {
      const f = createFixture();
      const boom = new Error('connection lost');
      f.users.create.mockRejectedValue(boom);

      await expect(f.service.register(DTO)).rejects.toBe(boom);
    });
  });

  describe('mail failure', () => {
    it('answers 503, keeps the pending user and attempt, and audits the failure', async () => {
      const f = createFixture({
        config: { REGISTRATION_CONFIRMATION_ENABLED: true },
      });
      f.mailer.send.mockRejectedValue(new Error('smtp down'));

      await expect(f.service.register(DTO)).rejects.toBeInstanceOf(
        MailUnavailableError,
      );

      expect(f.users.create).toHaveBeenCalled();
      expect(f.attempts.save).toHaveBeenCalled();
      expect(f.audit.confirmationSendFailed).toHaveBeenCalledWith({
        userId: 'user-1',
        method: 'otp',
      });
      expect(f.audit.confirmationSent).not.toHaveBeenCalled();
    });
  });

  describe('audit', () => {
    it('logs one success for an active registration', async () => {
      const f = createFixture();

      await f.service.register(DTO);

      expect(f.audit.registrationAttempt).toHaveBeenCalledTimes(1);
      expect(f.audit.registrationAttempt).toHaveBeenCalledWith('success', {
        email: 'a@b.co',
        userId: 'user-1',
      });
    });

    it('logs the send and one success for a pending registration', async () => {
      const f = createFixture({
        config: { REGISTRATION_CONFIRMATION_ENABLED: true },
      });

      await f.service.register(DTO);

      expect(f.audit.confirmationSent).toHaveBeenCalledWith({
        userId: 'user-1',
        method: 'otp',
      });
      expect(f.audit.registrationAttempt).toHaveBeenCalledTimes(1);
    });

    it('logs one failure with the error code on a duplicate email', async () => {
      const f = createFixture();
      f.users.existsByEmail.mockResolvedValue(true);

      await expect(f.service.register(DTO)).rejects.toBeInstanceOf(
        EmailTakenError,
      );

      expect(f.audit.registrationAttempt).toHaveBeenCalledTimes(1);
      expect(f.audit.registrationAttempt).toHaveBeenCalledWith('failure', {
        email: 'a@b.co',
        reason: 'EMAIL_TAKEN',
      });
    });

    it('never hands the password or its hash to the audit log', async () => {
      const f = createFixture({
        config: { REGISTRATION_CONFIRMATION_ENABLED: true },
      });

      await f.service.register(DTO);

      const logged = JSON.stringify([
        f.audit.registrationAttempt.mock.calls,
        f.audit.confirmationSent.mock.calls,
      ]);
      expect(logged).not.toContain('abcdefg1');
      expect(logged).not.toContain('hashed:');
    });
  });
});
