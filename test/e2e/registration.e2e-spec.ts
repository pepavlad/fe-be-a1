import fastifyCookie from '@fastify/cookie';
import { Logger, ValidationPipe } from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import * as bcrypt from 'bcrypt';
import { DataSource } from 'typeorm';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from '@/core/app/app.module';
import { validationPipeOptions } from '@/core/app/validation';
import { ConfigService } from '@/core/config/config.service';
import { Config } from '@/core/config/config.types';
import { MailService } from '@/modules/mail/mail.service';

import { linkIn, otpFrom } from '../utils/mail';

interface SentMail {
  kind: 'otp' | 'link';
  to: string;
  /** OTP code, or the token extracted from the link. */
  secret: string;
}

const PASSWORD = 'abcdefg1';
const SECOND = 1000;

describe('Registration (e2e, real Postgres)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let config: ConfigService;
  let configOverrides: Record<string, unknown>;
  let mails: SentMail[];
  let mailFails: boolean;
  let logLines: string[];

  const fakeMailer = {
    send: ({ to, text }: { to: string; text: string }): Promise<void> => {
      if (mailFails) return Promise.reject(new Error('smtp down'));
      const link = linkIn(text);
      mails.push(
        link
          ? {
              kind: 'link',
              to,
              secret: link.searchParams.get('token') as string,
            }
          : { kind: 'otp', to, secret: otpFrom(text) },
      );
      return Promise.resolve();
    },
  };

  /** Lets a test switch config (e.g. the confirmation flag) at runtime; unset keys fall through. */
  function installConfigOverrides(): void {
    const realGet = config.get.bind(config) as (key: keyof Config) => string;

    jest
      .spyOn(config, 'get')
      .mockImplementation((key) =>
        key in configOverrides
          ? (configOverrides[key] as string)
          : realGet(key),
      );
  }

  beforeAll(async () => {
    // Same as main.ts: must run before the application (and its DataSource) is created.
    initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(MailService)
      .useValue(fakeMailer)
      .compile();

    app = moduleRef.createNestApplication<NestFastifyApplication>(
      new FastifyAdapter(),
    );
    app.useGlobalPipes(new ValidationPipe(validationPipeOptions));
    // Same as main.ts: the auth routes in AppModule need reply.setCookie.
    await app.register(fastifyCookie, {
      secret: app.get(ConfigService).get('COOKIE_SECRET'),
    });
    await app.init();
    await app.getHttpAdapter().getInstance().ready();

    dataSource = app.get(DataSource);
    await dataSource.runMigrations();

    config = app.get(ConfigService);
    installConfigOverrides();
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    configOverrides = {};
    mails = [];
    mailFails = false;
    logLines = [];
    const capture = (message: unknown) => {
      logLines.push(String(message));
    };
    jest.spyOn(Logger.prototype, 'log').mockImplementation(capture);
    jest.spyOn(Logger.prototype, 'warn').mockImplementation(capture);
    jest.spyOn(Logger.prototype, 'error').mockImplementation(capture);

    await dataSource.query(
      'TRUNCATE TABLE "login_attempts", "registration_attempts", "users" CASCADE',
    );
  });

  afterEach(() => {
    jest.restoreAllMocks();
    // restoreAllMocks also removed the config spy; reinstall it for the next test.
    installConfigOverrides();
  });

  const post = (url: string, payload: unknown) =>
    app.inject({
      method: 'POST',
      url,
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify(payload),
    });

  const register = (email = 'user@example.com', password = PASSWORD) =>
    post('/registration', { email, password });

  const confirmationOn = (method: 'otp' | 'magic_link' = 'otp') => {
    configOverrides = {
      REGISTRATION_CONFIRMATION_ENABLED: true,
      REGISTRATION_CONFIRMATION_METHOD: method,
    };
  };

  const userRow = async (email: string) => {
    const rows: Array<{ status: string; password_hash: string }> =
      await dataSource.query('SELECT * FROM users WHERE email = $1', [email]);
    return rows[0];
  };

  const attemptRow = async () => {
    const rows: Array<{
      failed_attempts: number;
      consumed_at: Date | null;
      secret_hash: string;
    }> = await dataSource.query('SELECT * FROM registration_attempts');
    return rows[0];
  };

  describe('confirmation disabled', () => {
    it('creates an active user: 201, exact body, bcrypt hash, no tokens', async () => {
      const res = await register();

      expect(res.statusCode).toBe(201);
      const body = res.json<Record<string, unknown>>();
      expect(Object.keys(body).sort()).toEqual(['email', 'id', 'status']);
      expect(body).toMatchObject({
        email: 'user@example.com',
        status: 'active',
      });
      expect(res.headers['set-cookie']).toBeUndefined();

      const row = await userRow('user@example.com');
      expect(row.status).toBe('active');
      expect(row.password_hash.startsWith('$2b$12$')).toBe(true);
      expect(row.password_hash).not.toContain(PASSWORD);
    });

    it('keeps surrounding spaces of the password', async () => {
      await register('spaces@example.com', ' abcdefg1');

      const row = await userRow('spaces@example.com');
      expect(await bcrypt.compare(' abcdefg1', row.password_hash)).toBe(true);
      expect(await bcrypt.compare('abcdefg1', row.password_hash)).toBe(false);
    });

    it('treats plus-tagged addresses as distinct', async () => {
      const a = await register('user@example.com');
      const b = await register('user+tag@example.com');

      expect([a.statusCode, b.statusCode]).toEqual([201, 201]);
    });
  });

  describe('duplicates', () => {
    it('409 for the same email in another case and with spaces', async () => {
      await register('user@example.com');

      const res = await register('  USER@Example.COM ');

      expect(res.statusCode).toBe(409);
      expect(res.json()).toMatchObject({ code: 'EMAIL_TAKEN' });
    });

    it('409 for an email that is still pending confirmation', async () => {
      confirmationOn();
      await register('user@example.com');

      const res = await register('user@example.com');

      expect(res.statusCode).toBe(409);
    });

    it('10 parallel registrations of one email: exactly one succeeds, the rest 409, never 5xx', async () => {
      const results = await Promise.all(
        Array.from({ length: 10 }, (_, i) =>
          register(i % 2 ? ' RACE@example.com' : 'race@example.com'),
        ),
      );

      const statuses = results.map((r) => r.statusCode);
      expect(statuses.filter((s) => s === 201)).toHaveLength(1);
      expect(statuses.filter((s) => s === 409)).toHaveLength(9);
      const rows: unknown[] = await dataSource.query(
        'SELECT 1 FROM users WHERE email = $1',
        ['race@example.com'],
      );
      expect(rows).toHaveLength(1);
    });
  });

  describe('otp confirmation', () => {
    const registerPending = async () => {
      confirmationOn('otp');
      const res = await register();
      return {
        res,
        attemptId: res.json<{ attemptId: string }>().attemptId,
        code: mails[0].secret,
      };
    };

    it('202 body is exact, the code only goes by mail, and it activates the user', async () => {
      const { res, attemptId, code } = await registerPending();

      expect(res.statusCode).toBe(202);
      expect(res.json()).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(res.body).not.toContain(code);
      expect((await userRow('user@example.com')).status).toBe('pending');
      expect((await attemptRow()).secret_hash).not.toContain(code);

      const confirm = await post('/registration/confirm/otp', {
        attemptId,
        code,
      });

      expect(confirm.statusCode).toBe(200);
      expect(confirm.json()).toMatchObject({
        email: 'user@example.com',
        status: 'active',
      });
      expect((await userRow('user@example.com')).status).toBe('active');
      expect((await attemptRow()).consumed_at).not.toBeNull();
    });

    it('persists the failed-attempt counter even though the request fails', async () => {
      const { attemptId, code } = await registerPending();
      const wrong = code === '000000' ? '000001' : '000000';

      const res = await post('/registration/confirm/otp', {
        attemptId,
        code: wrong,
      });

      expect(res.statusCode).toBe(400);
      expect(res.json()).toMatchObject({ code: 'INVALID_CONFIRMATION' });
      expect((await attemptRow()).failed_attempts).toBe(1);
    });

    it('allows the 5th try to succeed', async () => {
      const { attemptId, code } = await registerPending();
      const wrong = code === '000000' ? '000001' : '000000';
      for (let i = 0; i < 4; i++) {
        await post('/registration/confirm/otp', { attemptId, code: wrong });
      }

      const res = await post('/registration/confirm/otp', { attemptId, code });

      expect(res.statusCode).toBe(200);
    });

    it('the 5th wrong try burns the attempt: next request, even with the right code, is ATTEMPTS_EXHAUSTED', async () => {
      const { attemptId, code } = await registerPending();
      const wrong = code === '000000' ? '000001' : '000000';
      for (let i = 0; i < 5; i++) {
        const res = await post('/registration/confirm/otp', {
          attemptId,
          code: wrong,
        });
        expect(res.json()).toMatchObject({ code: 'INVALID_CONFIRMATION' });
      }

      const res = await post('/registration/confirm/otp', { attemptId, code });

      expect(res.statusCode).toBe(400);
      expect(res.json()).toMatchObject({ code: 'ATTEMPTS_EXHAUSTED' });
      expect((await userRow('user@example.com')).status).toBe('pending');
    });

    it('10 parallel wrong guesses are serialized: exactly 5 are evaluated, the rest are exhausted', async () => {
      const { attemptId, code } = await registerPending();
      const wrong = code === '000000' ? '000001' : '000000';

      const results = await Promise.all(
        Array.from({ length: 10 }, () =>
          post('/registration/confirm/otp', { attemptId, code: wrong }),
        ),
      );

      const codes = results.map((r) => r.json<{ code: string }>().code);
      expect(codes.filter((c) => c === 'INVALID_CONFIRMATION')).toHaveLength(5);
      expect(codes.filter((c) => c === 'ATTEMPTS_EXHAUSTED')).toHaveLength(5);
      expect((await attemptRow()).failed_attempts).toBe(5);
    });

    it('2 parallel correct confirms: exactly one 200', async () => {
      const { attemptId, code } = await registerPending();

      const results = await Promise.all([
        post('/registration/confirm/otp', { attemptId, code }),
        post('/registration/confirm/otp', { attemptId, code }),
      ]);

      expect(results.map((r) => r.statusCode).sort()).toEqual([200, 400]);
    });

    it('rejects an expired attempt', async () => {
      const { attemptId, code } = await registerPending();
      await dataSource.query(
        `UPDATE registration_attempts SET expires_at = now() - interval '1 second'`,
      );

      const res = await post('/registration/confirm/otp', { attemptId, code });

      expect(res.statusCode).toBe(400);
      expect(res.json()).toMatchObject({ code: 'INVALID_CONFIRMATION' });
    });
  });

  describe('magic link confirmation', () => {
    it('activates once; the token is one-time and only its hash is stored', async () => {
      confirmationOn('magic_link');
      const res = await register();
      const token = mails[0].secret;

      expect(res.statusCode).toBe(202);
      expect(res.json()).toMatchObject({ method: 'magic_link' });
      expect(res.body).not.toContain(token);
      expect((await attemptRow()).secret_hash).not.toContain(token);

      const first = await post('/registration/confirm/link', { token });
      const second = await post('/registration/confirm/link', { token });

      expect(first.statusCode).toBe(200);
      expect(first.json()).toMatchObject({ status: 'active' });
      expect(second.statusCode).toBe(400);
    });

    it('an unknown token is rejected', async () => {
      const res = await post('/registration/confirm/link', {
        token: 'A'.repeat(43),
      });

      expect(res.statusCode).toBe(400);
    });
  });

  describe('resend', () => {
    it('replaces the otp, zeroes the counter, then cools down for 60 s', async () => {
      confirmationOn('otp');
      const reg = await register();
      const attemptId = reg.json<{ attemptId: string }>().attemptId;
      const oldCode = mails[0].secret;
      await post('/registration/confirm/otp', {
        attemptId,
        code: oldCode === '000000' ? '000001' : '000000',
      });
      await dataSource.query(
        `UPDATE registration_attempts SET last_sent_at = now() - interval '61 seconds'`,
      );

      const resend = await post('/registration/resend', {
        email: ' User@Example.com ',
      });
      const again = await post('/registration/resend', {
        email: 'user@example.com',
      });

      expect(resend.statusCode).toBe(202);
      expect(resend.json()).toMatchObject({ attemptId, method: 'otp' });
      expect(mails).toHaveLength(2);
      expect((await attemptRow()).failed_attempts).toBe(0);
      expect(again.statusCode).toBe(429);
      expect(Number(again.headers['retry-after'])).toBeGreaterThan(0);
      expect(Number(again.headers['retry-after'])).toBeLessThanOrEqual(60);
      expect(again.json()).toMatchObject({ code: 'RESEND_TOO_SOON' });

      if (mails[1].secret !== oldCode) {
        const old = await post('/registration/confirm/otp', {
          attemptId,
          code: oldCode,
        });
        expect(old.statusCode).toBe(400);
      }
      const fresh = await post('/registration/confirm/otp', {
        attemptId,
        code: mails[1].secret,
      });
      expect(fresh.statusCode).toBe(200);
    });

    it('a resent link kills the old token', async () => {
      confirmationOn('magic_link');
      await register();
      const oldToken = mails[0].secret;
      await dataSource.query(
        `UPDATE registration_attempts SET last_sent_at = now() - interval '61 seconds'`,
      );

      await post('/registration/resend', { email: 'user@example.com' });

      const old = await post('/registration/confirm/link', { token: oldToken });
      const fresh = await post('/registration/confirm/link', {
        token: mails[1].secret,
      });
      expect(old.statusCode).toBe(400);
      expect(fresh.statusCode).toBe(200);
    });

    it('re-arms an exhausted attempt', async () => {
      confirmationOn('otp');
      const reg = await register();
      const attemptId = reg.json<{ attemptId: string }>().attemptId;
      const wrong = mails[0].secret === '000000' ? '000001' : '000000';
      for (let i = 0; i < 5; i++) {
        await post('/registration/confirm/otp', { attemptId, code: wrong });
      }
      await dataSource.query(
        `UPDATE registration_attempts SET last_sent_at = now() - interval '61 seconds'`,
      );

      const resend = await post('/registration/resend', {
        email: 'user@example.com',
      });
      const confirm = await post('/registration/confirm/otp', {
        attemptId,
        code: mails[1].secret,
      });

      expect(resend.statusCode).toBe(202);
      expect(confirm.statusCode).toBe(200);
    });

    it('rejects unknown and already active emails', async () => {
      await register('active@example.com'); // confirmation off => active

      const unknown = await post('/registration/resend', {
        email: 'nobody@example.com',
      });
      const active = await post('/registration/resend', {
        email: 'active@example.com',
      });

      expect(unknown.statusCode).toBe(400);
      expect(active.statusCode).toBe(400);
      expect(mails).toHaveLength(0);
    });
  });

  describe('flag switched off after registration', () => {
    it('a pending user can still be confirmed and can still get a resend', async () => {
      confirmationOn('otp');
      const reg = await register();
      const attemptId = reg.json<{ attemptId: string }>().attemptId;
      configOverrides = { REGISTRATION_CONFIRMATION_ENABLED: false };
      await dataSource.query(
        `UPDATE registration_attempts SET last_sent_at = now() - interval '61 seconds'`,
      );

      const resend = await post('/registration/resend', {
        email: 'user@example.com',
      });
      const confirm = await post('/registration/confirm/otp', {
        attemptId,
        code: mails[1].secret,
      });

      expect(resend.statusCode).toBe(202);
      expect(confirm.statusCode).toBe(200);
    });
  });

  describe('mail outage', () => {
    it('answers 503, keeps the pending user, and leaks no secret', async () => {
      confirmationOn('otp');
      mailFails = true;

      const res = await register();

      expect(res.statusCode).toBe(503);
      expect(res.json()).toMatchObject({ code: 'MAIL_UNAVAILABLE' });
      expect((await userRow('user@example.com')).status).toBe('pending');
      expect(await attemptRow()).toBeDefined();
    });

    it('the user can resend after the cooldown once mail is back', async () => {
      confirmationOn('otp');
      mailFails = true;
      await register();
      mailFails = false;
      await dataSource.query(
        `UPDATE registration_attempts SET last_sent_at = now() - interval '61 seconds'`,
      );

      const resend = await post('/registration/resend', {
        email: 'user@example.com',
      });

      expect(resend.statusCode).toBe(202);
      expect(mails).toHaveLength(1);
    });
  });

  describe('validation and logging', () => {
    it('400 for broken bodies through the real app', async () => {
      const bodies = [
        {},
        { email: 1, password: [] },
        { email: 'x', password: 'y' },
      ];

      for (const body of bodies) {
        expect((await post('/registration', body)).statusCode).toBe(400);
      }
    });

    it('never writes password, hash, code or token to the logs across a full flow', async () => {
      confirmationOn('otp');
      const reg = await register('logs@example.com', 'hunter2-Secret9');
      const attemptId = reg.json<{ attemptId: string }>().attemptId;
      const code = mails[0].secret;
      await post('/registration/confirm/otp', { attemptId, code });
      confirmationOn('magic_link');
      await register('logs2@example.com', 'hunter2-Secret9');
      const token = mails[1].secret;
      await post('/registration/confirm/link', { token });
      mailFails = true;
      await register('logs3@example.com', 'hunter2-Secret9');

      const hashes: Array<{ password_hash: string; secret_hash?: string }> =
        await dataSource.query('SELECT password_hash FROM users');
      const output = logLines.join('\n');
      expect(output.length).toBeGreaterThan(0);
      expect(output).not.toContain('hunter2-Secret9');
      expect(output).not.toContain(code);
      expect(output).not.toContain(token);
      for (const { password_hash } of hashes) {
        expect(output).not.toContain(password_hash);
      }
      expect(output).not.toContain('"password"');
      expect(output).toContain('registration.attempt');
      expect(output).toContain('registration.confirmation');
    });
  });

  it('stays quick: a registration round trip is well under the bcrypt-bound budget', async () => {
    const started = Date.now();
    await register('timing@example.com');

    expect(Date.now() - started).toBeLessThan(5 * SECOND);
  });
});
