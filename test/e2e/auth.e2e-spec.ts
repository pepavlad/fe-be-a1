import { Controller, Get, Module, Post, UseGuards } from '@nestjs/common';
import { NestFastifyApplication } from '@nestjs/platform-fastify';
import * as jwt from 'jsonwebtoken';
import type { Response as InjectResponse } from 'light-my-request';
import { DataSource } from 'typeorm';

import { Public } from '@/core/access/public.decorator';
import { ConfigService } from '@/core/config/config.service';
import { ServiceUnavailableError } from '@/modules/auth/auth.errors';
import { AuthModule } from '@/modules/auth/auth.module';
import { CurrentUserId } from '@/modules/auth/decorators/current-user-id.decorator';
import { AccessTokenGuard } from '@/modules/auth/guards/access-token.guard';
import { CsrfGuard } from '@/modules/auth/guards/csrf.guard';
import { TokenService } from '@/modules/auth/token.service';
import { UsersService } from '@/modules/users/users.service';

import {
  captureLogs,
  createE2eApp,
  installConfigOverrides,
  jsonPost,
  truncateAll,
} from '../utils/e2e-app';
import { linkIn, otpFrom } from '../utils/mail';

/**
 * Stands in for a route of another module protected by the auth guards alone:
 * `@Public()` makes the global RBAC guard step aside, so only these run.
 */
@Public()
@Controller('e2e-protected')
class ProtectedController {
  @Get()
  @UseGuards(AccessTokenGuard)
  whoAmI(@CurrentUserId() userId: string | undefined) {
    return { userId };
  }

  /** A state-changing route, guarded as the README's RBAC recipe says. */
  @Post()
  @UseGuards(CsrfGuard, AccessTokenGuard)
  change(@CurrentUserId() userId: string | undefined) {
    return { userId };
  }
}

@Module({ imports: [AuthModule], controllers: [ProtectedController] })
class ProtectedModule {}

interface SentMail {
  kind: 'otp' | 'link';
  to: string;
  /** OTP code, or the `<attemptId>.<secret>` token from the link fragment. */
  secret: string;
  link?: URL;
}

interface AttemptRow {
  id: string;
  user_id: string;
  method: string;
  attempts: number;
  consumed_reason: string | null;
  last_sent_at: Date;
}

interface ParsedCookie {
  name: string;
  value: string;
  attrs: string[];
}

const PASSWORD = 'abcdefg1';
const EMAIL = 'user@example.com';
const ACCESS_ATTRS = [
  'HttpOnly',
  'Max-Age=900',
  'Path=/',
  'SameSite=Strict',
  'Secure',
];
const REFRESH_ATTRS = [
  'HttpOnly',
  'Max-Age=2592000',
  'Path=/auth/refresh',
  'SameSite=Strict',
  'Secure',
];
const CLAIMS = ['aud', 'exp', 'iat', 'iss', 'sub', 'token_use'];
const UNUSED_UUID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
/** CORS origin of this suite's app; CsrfGuard still sees FRONTEND_ORIGIN unset unless a test overrides it. */
const BOOT_FRONTEND_ORIGIN = 'https://app.example.com';

function setCookieLines(res: InjectResponse): string[] {
  const header = res.headers['set-cookie'];
  if (header === undefined) return [];
  return Array.isArray(header) ? header : [String(header)];
}

function parseCookies(res: InjectResponse): Record<string, ParsedCookie> {
  const out: Record<string, ParsedCookie> = {};
  for (const line of setCookieLines(res)) {
    const [pair, ...attrs] = line.split('; ');
    const eq = pair.indexOf('=');
    const name = pair.slice(0, eq);
    out[name] = { name, value: pair.slice(eq + 1), attrs: attrs.sort() };
  }
  return out;
}

function payloadOf(token: string): Record<string, unknown> {
  return JSON.parse(
    Buffer.from(token.split('.')[1], 'base64url').toString('utf8'),
  ) as Record<string, unknown>;
}

function base64url(value: object): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

const wrongCode = (code: string) => (code === '000000' ? '000001' : '000000');

describe('Auth (e2e, real Postgres)', () => {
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
              secret: new URLSearchParams(link.hash.slice(1)).get(
                'token',
              ) as string,
              link,
            }
          : { kind: 'otp', to, secret: otpFrom(text) },
      );
      return Promise.resolve();
    },
  };

  const overrides = () => configOverrides;
  let post: ReturnType<typeof jsonPost>;

  beforeAll(async () => {
    ({ app, dataSource, config } = await createE2eApp({
      mailer: fakeMailer,
      extraImports: [ProtectedModule],
      bootConfig: { FRONTEND_ORIGIN: BOOT_FRONTEND_ORIGIN },
    }));
    post = jsonPost(app);
    installConfigOverrides(config, overrides);
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    configOverrides = {};
    mails = [];
    mailFails = false;
    logLines = [];
    captureLogs(logLines);

    await truncateAll(dataSource);
  });

  afterEach(() => {
    jest.restoreAllMocks();
    // restoreAllMocks also removed the config spy; reinstall it for the next test.
    installConfigOverrides(config, overrides);
  });

  const withCookies = (cookies: Record<string, string>) => ({
    cookie: Object.entries(cookies)
      .map(([k, v]) => `${k}=${v}`)
      .join('; '),
  });

  /** Active user through the public registration route (confirmation is off by env). */
  const createUser = async (email = EMAIL): Promise<string> => {
    const res = await post('/registration', { email, password: PASSWORD });
    expect(res.statusCode).toBe(201);
    return res.json<{ id: string }>().id;
  };

  const setStatus = (email: string, status: string) =>
    dataSource.query('UPDATE users SET status = $1 WHERE email = $2', [
      status,
      email,
    ]);

  const login = (email = EMAIL, password = PASSWORD) =>
    post('/auth/login', { email, password });

  const confirmationOn = (method: 'otp' | 'magic_link' = 'otp') => {
    configOverrides = {
      LOGIN_EMAIL_CONFIRMATION_ENABLED: 'true',
      LOGIN_EMAIL_CONFIRMATION_METHOD: method,
    };
  };

  const attemptRows = (): Promise<AttemptRow[]> =>
    dataSource.query('SELECT * FROM login_attempts ORDER BY created_at');

  const shiftLastSent = () =>
    dataSource.query(
      `UPDATE login_attempts SET last_sent_at = now() - interval '61 seconds'`,
    );

  /** Logs in directly (flag off) and returns the issued token values. */
  const loginTokens = async (email = EMAIL) => {
    const res = await login(email);
    expect(res.statusCode).toBe(204);
    const cookies = parseCookies(res);
    return {
      access: cookies.access_token.value,
      refresh: cookies.refresh_token.value,
    };
  };

  /** Starts an OTP challenge for an active user. */
  const startOtp = async () => {
    await createUser();
    confirmationOn('otp');
    const res = await login();
    expect(res.statusCode).toBe(202);
    return {
      res,
      attemptId: res.json<{ attemptId: string }>().attemptId,
      code: mails[0].secret,
    };
  };

  const confirmOtp = (attemptId: string, code: string) =>
    post('/auth/login/confirm', { attemptId, code });

  const expectAuthCookies = (res: InjectResponse) => {
    const cookies = parseCookies(res);
    expect(Object.keys(cookies).sort()).toEqual([
      'access_token',
      'refresh_token',
    ]);
    expect(cookies.access_token.attrs).toEqual(ACCESS_ATTRS);
    expect(cookies.refresh_token.attrs).toEqual(REFRESH_ATTRS);
    for (const line of setCookieLines(res)) {
      expect(line.toLowerCase()).not.toContain('domain');
    }
    return cookies;
  };

  describe('login without confirmation', () => {
    it('204, empty body, two cookies with exact attributes, six-claim JWTs', async () => {
      const userId = await createUser();

      const res = await login(' USER@Example.com ');

      expect(res.statusCode).toBe(204);
      expect(res.body).toBe('');
      const cookies = expectAuthCookies(res);

      const access = payloadOf(cookies.access_token.value);
      expect(Object.keys(access).sort()).toEqual(CLAIMS);
      expect(access).toMatchObject({ sub: userId, token_use: 'access' });
      expect(Number(access.exp) - Number(access.iat)).toBe(900);

      const refresh = payloadOf(cookies.refresh_token.value);
      expect(Object.keys(refresh).sort()).toEqual(CLAIMS);
      expect(refresh).toMatchObject({ sub: userId, token_use: 'refresh' });
      expect(Number(refresh.exp) - Number(refresh.iat)).toBe(2592000);
    });

    it('401 with one byte-identical body for every failure cause, no cookie', async () => {
      await createUser();
      for (const email of [
        'pending@example.com',
        'blocked@example.com',
        'deleting@example.com',
        'deleted@example.com',
      ]) {
        await createUser(email);
        await setStatus(email, email.split('@')[0]);
      }

      const responses = await Promise.all([
        login('nobody@example.com'),
        login(EMAIL, 'wrong-password1'),
        login('pending@example.com'),
        login('blocked@example.com'),
        login('deleting@example.com'),
        login('deleted@example.com'),
      ]);

      for (const res of responses) {
        expect(res.statusCode).toBe(401);
        expect(res.headers['set-cookie']).toBeUndefined();
      }
      expect(new Set(responses.map((r) => r.body)).size).toBe(1);
      expect(responses[0].json()).toEqual({
        statusCode: 401,
        code: 'invalid_credentials',
        message: 'Invalid credentials',
      });
    });

    it('400 from validation for a broken body', async () => {
      const res = await post('/auth/login', { email: 'nope', password: '' });

      expect(res.statusCode).toBe(400);
      expect(res.headers['set-cookie']).toBeUndefined();
    });
  });

  describe('otp challenge', () => {
    it('202 exact body, confirm with the mailed code sets cookies, reuse is 400', async () => {
      const { res, attemptId, code } = await startOtp();

      expect(res.json()).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(res.body).not.toContain(code);
      expect(res.headers['set-cookie']).toBeUndefined();
      expect(mails).toHaveLength(1);
      expect(mails[0].to).toBe(EMAIL);

      const confirm = await confirmOtp(attemptId, code);

      expect(confirm.statusCode).toBe(204);
      expect(confirm.body).toBe('');
      const cookies = expectAuthCookies(confirm);
      const [row] = await attemptRows();
      expect(row.consumed_reason).toBe('confirmed');

      const reuse = await confirmOtp(attemptId, code);
      expect(reuse.statusCode).toBe(400);
      expect(reuse.json()).toMatchObject({ code: 'invalid_confirmation' });
      expect(reuse.headers['set-cookie']).toBeUndefined();

      const output = logLines.join('\n');
      expect(output).not.toContain(code);
      expect(output).not.toContain(cookies.access_token.value);
      expect(output).not.toContain(cookies.refresh_token.value);
    });

    it('login again within 60 s: 429 resend_too_soon with Retry-After, no new mail', async () => {
      await startOtp();

      const again = await login();

      expect(again.statusCode).toBe(429);
      expect(again.json()).toMatchObject({ code: 'resend_too_soon' });
      const retryAfter = Number(again.headers['retry-after']);
      expect(retryAfter).toBeGreaterThan(0);
      expect(retryAfter).toBeLessThanOrEqual(60);
      expect(again.json()).toMatchObject({ retryAfterSeconds: retryAfter });
      expect(mails).toHaveLength(1);
    });

    it('resend after 60 s: 202, the old code is dead, the new one works', async () => {
      const { attemptId, code: oldCode } = await startOtp();
      await shiftLastSent();

      const resend = await post('/auth/login/resend', { attemptId });

      expect(resend.statusCode).toBe(202);
      expect(resend.json()).toEqual({
        method: 'otp',
        attemptId,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(mails).toHaveLength(2);
      const newCode = mails[1].secret;
      if (newCode !== oldCode) {
        expect((await confirmOtp(attemptId, oldCode)).statusCode).toBe(400);
      }
      const fresh = await confirmOtp(attemptId, newCode);
      expect(fresh.statusCode).toBe(204);
      expectAuthCookies(fresh);
    });

    it('resend within 60 s: 429 with Retry-After', async () => {
      const { attemptId } = await startOtp();

      const res = await post('/auth/login/resend', { attemptId });

      expect(res.statusCode).toBe(429);
      expect(res.json()).toMatchObject({ code: 'resend_too_soon' });
      expect(Number(res.headers['retry-after'])).toBeGreaterThan(0);
      expect(mails).toHaveLength(1);
    });

    it('5 parallel wrong codes count exactly 5 tries; the next request is 429 attempts_exhausted', async () => {
      const { attemptId, code } = await startOtp();

      const results = await Promise.all(
        Array.from({ length: 5 }, () => confirmOtp(attemptId, wrongCode(code))),
      );

      expect(results.map((r) => r.statusCode)).toEqual([
        400, 400, 400, 400, 400,
      ]);
      const [row] = await attemptRows();
      expect(row.attempts).toBe(5);
      expect(row.consumed_reason).toBe('attempts_exhausted');

      const next = await confirmOtp(attemptId, code);
      expect(next.statusCode).toBe(429);
      expect(next.json()).toMatchObject({ code: 'attempts_exhausted' });
      expect(next.headers['set-cookie']).toBeUndefined();
    });

    it('10 parallel wrong codes never exceed 5 counted tries', async () => {
      const { attemptId, code } = await startOtp();

      const results = await Promise.all(
        Array.from({ length: 10 }, () =>
          confirmOtp(attemptId, wrongCode(code)),
        ),
      );

      const codes = results.map((r) => r.json<{ code: string }>().code);
      expect(codes.filter((c) => c === 'invalid_confirmation')).toHaveLength(5);
      expect(codes.filter((c) => c === 'attempts_exhausted')).toHaveLength(5);
      expect((await attemptRows())[0].attempts).toBe(5);
    });

    it('a login right after 5 wrong codes is 429 resend_too_soon, no mail; 60 s later it is 202', async () => {
      const { attemptId, code } = await startOtp();
      for (let i = 0; i < 5; i++) {
        await confirmOtp(attemptId, wrongCode(code));
      }
      expect((await attemptRows())[0].consumed_reason).toBe(
        'attempts_exhausted',
      );

      const again = await login();

      expect(again.statusCode).toBe(429);
      expect(again.json()).toMatchObject({ code: 'resend_too_soon' });
      expect(Number(again.headers['retry-after'])).toBeGreaterThan(0);
      expect(mails).toHaveLength(1);
      expect(await attemptRows()).toHaveLength(1);

      await shiftLastSent();
      const later = await login();

      expect(later.statusCode).toBe(202);
      expect(mails).toHaveLength(2);
      expect(await attemptRows()).toHaveLength(2);
    });

    it('the 5th try is still checked', async () => {
      const { attemptId, code } = await startOtp();
      for (let i = 0; i < 4; i++) {
        await confirmOtp(attemptId, wrongCode(code));
      }

      expect((await confirmOtp(attemptId, code)).statusCode).toBe(204);
    });

    it('2 parallel correct confirms: exactly one 204 with cookies, the other 400', async () => {
      const { attemptId, code } = await startOtp();

      const results = await Promise.all([
        confirmOtp(attemptId, code),
        confirmOtp(attemptId, code),
      ]);

      const sorted = [...results].sort((a, b) => a.statusCode - b.statusCode);
      expect(sorted.map((r) => r.statusCode)).toEqual([204, 400]);
      expectAuthCookies(sorted[0]);
      expect(sorted[1].headers['set-cookie']).toBeUndefined();
    });

    it('5 parallel logins leave exactly one open attempt and send one mail', async () => {
      await createUser();
      confirmationOn('otp');

      const results = await Promise.all(
        Array.from({ length: 5 }, () => login()),
      );

      const statuses = results.map((r) => r.statusCode).sort((a, b) => a - b);
      expect(statuses).toEqual([202, 429, 429, 429, 429]);
      const open: unknown[] = await dataSource.query(
        'SELECT 1 FROM login_attempts WHERE consumed_reason IS NULL',
      );
      expect(open).toHaveLength(1);
      expect(mails).toHaveLength(1);
    });

    it('a code for a user blocked after login: 401 invalid_credentials, attempt consumed as user_inactive', async () => {
      const { attemptId, code } = await startOtp();
      await setStatus(EMAIL, 'blocked');

      const res = await confirmOtp(attemptId, code);

      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ code: 'invalid_credentials' });
      expect(res.headers['set-cookie']).toBeUndefined();
      expect((await attemptRows())[0].consumed_reason).toBe('user_inactive');
    });

    it('a signing failure rolls the confirm back: 503, the attempt stays open and still works', async () => {
      const { attemptId, code } = await startOtp();
      jest
        .spyOn(app.get(TokenService), 'issuePair')
        .mockImplementationOnce(() => {
          throw new ServiceUnavailableError();
        });

      const failed = await confirmOtp(attemptId, code);

      expect(failed.statusCode).toBe(503);
      expect(failed.json()).toMatchObject({ code: 'service_unavailable' });
      expect(failed.headers['set-cookie']).toBeUndefined();
      const [row] = await attemptRows();
      expect(row.consumed_reason).toBeNull();
      expect(row.attempts).toBe(0);

      expect((await confirmOtp(attemptId, code)).statusCode).toBe(204);
    });
  });

  describe('magic link challenge', () => {
    it('the link carries the token in the fragment; confirming it sets cookies', async () => {
      await createUser();
      confirmationOn('magic_link');

      const res = await login();

      expect(res.statusCode).toBe(202);
      expect(res.json()).toMatchObject({ method: 'magic_link' });
      const [mail] = mails;
      expect(mail.kind).toBe('link');
      expect(mail.link?.search).toBe('');
      expect(mail.link?.hash.startsWith('#token=')).toBe(true);
      expect(res.body).not.toContain(mail.secret.split('.')[1]);

      const confirm = await post('/auth/login/confirm', {
        token: mail.secret,
      });

      expect(confirm.statusCode).toBe(204);
      expectAuthCookies(confirm);
      expect((await attemptRows())[0].consumed_reason).toBe('confirmed');
    });

    it('an otp-shaped body for a link attempt is 400 invalid_confirmation', async () => {
      await createUser();
      confirmationOn('magic_link');
      const attemptId = (await login()).json<{ attemptId: string }>().attemptId;

      const res = await confirmOtp(attemptId, '123456');

      expect(res.statusCode).toBe(400);
      expect(res.json()).toMatchObject({ code: 'invalid_confirmation' });
    });
  });

  describe('mail outage', () => {
    it('503 with the attempt details, the row exists, and resend works once SMTP is back', async () => {
      await createUser();
      confirmationOn('otp');
      mailFails = true;

      const res = await login();

      expect(res.statusCode).toBe(503);
      const body = res.json<Record<string, unknown>>();
      expect(body).toMatchObject({
        code: 'mail_unavailable',
        confirmationRequired: true,
        method: 'otp',
        retryAfterSeconds: 60,
      });
      const rows = await attemptRows();
      expect(rows).toHaveLength(1);
      expect(body.attemptId).toBe(rows[0].id);
      expect(logLines).toContain('Login email failed: smtp down');

      mailFails = false;
      await shiftLastSent();
      const resend = await post('/auth/login/resend', {
        attemptId: rows[0].id,
      });

      expect(resend.statusCode).toBe(202);
      expect(mails).toHaveLength(1);
      expect((await confirmOtp(rows[0].id, mails[0].secret)).statusCode).toBe(
        204,
      );
    });
  });

  describe('flag switched off after a challenge started', () => {
    it('the open attempt can still be confirmed; a new login is direct', async () => {
      const { attemptId, code } = await startOtp();
      configOverrides = {};

      const confirm = await confirmOtp(attemptId, code);
      const direct = await login();

      expect(confirm.statusCode).toBe(204);
      expectAuthCookies(confirm);
      expect(direct.statusCode).toBe(204);
      expectAuthCookies(direct);
      expect(mails).toHaveLength(1);
    });
  });

  describe('refresh', () => {
    const refresh = (headers: Record<string, string> = {}, payload?: unknown) =>
      post('/auth/refresh', payload, headers);

    const refreshSecret = () => config.get('JWT_REFRESH_SECRET');

    /** Every session failure must look exactly like this, with no cookie. */
    const expectInvalidSession = (res: InjectResponse) => {
      expect(res.statusCode).toBe(401);
      expect(res.json()).toEqual({
        statusCode: 401,
        code: 'invalid_session',
        message: 'Invalid session',
      });
      expect(res.headers['set-cookie']).toBeUndefined();
    };

    it('204 with a fresh pair from the refresh cookie', async () => {
      const userId = await createUser();
      const { refresh: token } = await loginTokens();

      const res = await refresh(withCookies({ refresh_token: token }));

      expect(res.statusCode).toBe(204);
      expect(res.body).toBe('');
      const cookies = expectAuthCookies(res);
      expect(payloadOf(cookies.access_token.value)).toMatchObject({
        sub: userId,
        token_use: 'access',
      });
      expect(payloadOf(cookies.refresh_token.value)).toMatchObject({
        sub: userId,
        token_use: 'refresh',
      });
    });

    it('ignores a refresh token sent in the body or the query', async () => {
      await createUser();
      const { refresh: token } = await loginTokens();

      expectInvalidSession(await refresh({}, { refreshToken: token }));
      expectInvalidSession(
        await app.inject({
          method: 'POST',
          url: `/auth/refresh?refreshToken=${token}&refresh_token=${token}`,
        }),
      );
    });

    it('401 for an access token, garbage, alg none, a future iat or an expired token in the cookie', async () => {
      const userId = await createUser();
      const { access } = await loginTokens();
      const now = Math.floor(Date.now() / 1000);
      const claims = {
        sub: userId,
        iss: config.get('JWT_ISSUER'),
        aud: config.get('JWT_AUDIENCE'),
        token_use: 'refresh',
      };
      const algNone = `${base64url({ alg: 'none', typ: 'JWT' })}.${base64url({
        ...claims,
        iat: now,
        exp: now + 600,
      })}.`;
      const futureIat = jwt.sign(
        { ...claims, iat: now + 120, exp: now + 3600 },
        refreshSecret(),
        { algorithm: 'HS256' },
      );
      const expired = jwt.sign(
        { ...claims, iat: now - 7200, exp: now - 3600 },
        refreshSecret(),
        { algorithm: 'HS256' },
      );

      for (const token of [access, 'garbage', algNone, futureIat, expired]) {
        expectInvalidSession(
          await refresh(withCookies({ refresh_token: token })),
        );
      }
      expectInvalidSession(await refresh());
    });

    it('401 once the user is blocked, identical body, no cookie', async () => {
      await createUser();
      const { refresh: token } = await loginTokens();
      await setStatus(EMAIL, 'blocked');

      expectInvalidSession(
        await refresh(withCookies({ refresh_token: token })),
      );
    });

    it('503 service_unavailable, not 401, when the user lookup fails', async () => {
      await createUser();
      const { refresh: token } = await loginTokens();
      jest
        .spyOn(app.get(UsersService), 'findStatusById')
        .mockRejectedValueOnce(new Error('db down'));

      const res = await refresh(withCookies({ refresh_token: token }));

      expect(res.statusCode).toBe(503);
      expect(res.json()).toMatchObject({ code: 'service_unavailable' });
      expect(res.headers['set-cookie']).toBeUndefined();
      expect(logLines).toContain('db down');
    });
  });

  describe('logout', () => {
    const clearedAttrs = (res: InjectResponse) => {
      const parsed = parseCookies(res);
      return [parsed.access_token?.attrs, parsed.refresh_token?.attrs];
    };

    it.each([
      [
        'with content-type: application/json',
        { 'content-type': 'application/json' },
      ],
      ['without a content-type', {}],
    ])(
      'a body-less POST %s is 204 and clears both cookies',
      async (_n, headers) => {
        const res = await app.inject({
          method: 'POST',
          url: '/auth/logout',
          headers,
        });

        expect(res.statusCode).toBe(204);
        expect(clearedAttrs(res)).toEqual([
          ['HttpOnly', 'Max-Age=0', 'Path=/', 'SameSite=Strict', 'Secure'],
          [
            'HttpOnly',
            'Max-Age=0',
            'Path=/auth/refresh',
            'SameSite=Strict',
            'Secure',
          ],
        ]);
      },
    );

    it.each([
      ['no cookies', {}],
      ['garbage cookies', { access_token: 'x.y.z', refresh_token: 'nope' }],
    ])('204 and clears both cookies with %s', async (_n, cookies) => {
      const res = await post('/auth/logout', undefined, withCookies(cookies));

      expect(res.statusCode).toBe(204);
      expect(res.body).toBe('');
      const parsed = parseCookies(res);
      expect(parsed.access_token).toEqual({
        name: 'access_token',
        value: '',
        attrs: ['HttpOnly', 'Max-Age=0', 'Path=/', 'SameSite=Strict', 'Secure'],
      });
      expect(parsed.refresh_token).toEqual({
        name: 'refresh_token',
        value: '',
        attrs: [
          'HttpOnly',
          'Max-Age=0',
          'Path=/auth/refresh',
          'SameSite=Strict',
          'Secure',
        ],
      });
    });
  });

  describe('csrf', () => {
    it('403 csrf_rejected for a foreign Origin, before any work is done', async () => {
      await createUser();

      const res = await post(
        '/auth/login',
        { email: EMAIL, password: PASSWORD },
        { origin: 'https://evil.example' },
      );

      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual({
        statusCode: 403,
        code: 'csrf_rejected',
        message: 'Request rejected',
      });
      expect(res.headers['set-cookie']).toBeUndefined();
    });

    it('the same origin passes', async () => {
      const res = await post('/auth/logout', undefined, {
        origin: 'http://localhost:80',
      });

      expect(res.statusCode).toBe(204);
    });

    it('the trusted frontend origin needs X-CSRF-Protection: 1', async () => {
      configOverrides = { FRONTEND_ORIGIN: 'https://app.example.com' };
      const origin = { origin: 'https://app.example.com' };

      const without = await post('/auth/logout', undefined, origin);
      const withHeader = await post('/auth/logout', undefined, {
        ...origin,
        'x-csrf-protection': '1',
      });

      expect(without.statusCode).toBe(403);
      expect(without.json()).toMatchObject({ code: 'csrf_rejected' });
      expect(withHeader.statusCode).toBe(204);
    });
  });

  describe('cors (configured by configureApp, as in main.ts)', () => {
    const preflight = (origin: string) =>
      app.inject({
        method: 'OPTIONS',
        url: '/auth/login',
        headers: {
          origin,
          'access-control-request-method': 'POST',
          'access-control-request-headers': 'content-type,x-csrf-protection',
        },
      });

    it('a preflight from FRONTEND_ORIGIN allows it with credentials and X-CSRF-Protection', async () => {
      const res = await preflight(BOOT_FRONTEND_ORIGIN);

      expect(res.statusCode).toBe(204);
      expect(res.headers['access-control-allow-origin']).toBe(
        BOOT_FRONTEND_ORIGIN,
      );
      expect(res.headers['access-control-allow-credentials']).toBe('true');
      const allowed = String(res.headers['access-control-allow-headers'])
        .toLowerCase()
        .split(',')
        .map((h) => h.trim());
      expect(allowed).toEqual(
        expect.arrayContaining(['content-type', 'x-csrf-protection']),
      );
    });

    it('a preflight from a foreign origin gets no access-control-allow-origin', async () => {
      const res = await preflight('https://evil.example');

      expect(res.headers['access-control-allow-origin']).toBeUndefined();
    });
  });

  describe('AccessTokenGuard on a route of another module', () => {
    const whoAmI = (cookies: Record<string, string> = {}) =>
      app.inject({
        method: 'GET',
        url: '/e2e-protected',
        headers: withCookies(cookies),
      });

    it('200 with the user id for an active user', async () => {
      const userId = await createUser();
      const { access } = await loginTokens();

      const res = await whoAmI({ access_token: access });

      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ userId });
    });

    it('401 invalid_session after the user is deleted', async () => {
      await createUser();
      const { access } = await loginTokens();
      await setStatus(EMAIL, 'deleted');

      const res = await whoAmI({ access_token: access });

      expect(res.statusCode).toBe(401);
      expect(res.json()).toMatchObject({ code: 'invalid_session' });
    });

    it('401 invalid_session for a refresh token in access_token, or no cookie', async () => {
      await createUser();
      const { refresh } = await loginTokens();

      const swapped = await whoAmI({ access_token: refresh });
      const none = await whoAmI();

      expect(swapped.statusCode).toBe(401);
      expect(swapped.json()).toMatchObject({ code: 'invalid_session' });
      expect(none.statusCode).toBe(401);
      expect(none.body).toBe(swapped.body);
    });

    it('a state-changing route with CsrfGuard: 403 for a foreign Origin, 201 for the same origin', async () => {
      const userId = await createUser();
      const { access } = await loginTokens();
      const change = (origin: string) =>
        post('/e2e-protected', undefined, {
          ...withCookies({ access_token: access }),
          origin,
        });

      const foreign = await change('https://evil.example');
      const same = await change('http://localhost:80');

      expect(foreign.statusCode).toBe(403);
      expect(foreign.json()).toMatchObject({ code: 'csrf_rejected' });
      expect(same.statusCode).toBe(201);
      expect(same.json()).toEqual({ userId });
    });

    it('503, not 401, when the user lookup fails', async () => {
      await createUser();
      const { access } = await loginTokens();
      jest
        .spyOn(app.get(UsersService), 'findStatusById')
        .mockRejectedValueOnce(new Error('db down'));

      const res = await whoAmI({ access_token: access });

      expect(res.statusCode).toBe(503);
      expect(res.json()).toMatchObject({ code: 'authorization_unavailable' });
      expect(logLines).toContain(
        '{"event":"auth.access_lookup_failed","errorName":"Error"}',
      );
      expect(logLines).not.toContain('db down');
    });
  });

  describe('readiness', () => {
    it('GET /health/ready is 200 when every route is declared', async () => {
      const res = await app.inject({ method: 'GET', url: '/health/ready' });

      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ status: 'ok' });
    });
  });

  describe('malformed ids are validation errors, never a 503 from a bad uuid cast', () => {
    it.each([
      [
        'confirm otp shape',
        '/auth/login/confirm',
        { attemptId: 'not-a-uuid', code: '123456' },
      ],
      [
        'confirm token shape',
        '/auth/login/confirm',
        { token: `${'-'.repeat(36)}.${'A'.repeat(43)}` },
      ],
      ['resend', '/auth/login/resend', { attemptId: 'not-a-uuid' }],
    ])('%s → 400', async (_n, url, body) => {
      const res = await post(url, body);

      expect(res.statusCode).toBe(400);
      expect(logLines.join('\n')).not.toContain('uuid');
    });

    it('an unknown but well-formed attempt id is 400 invalid_confirmation', async () => {
      const confirm = await confirmOtp(UNUSED_UUID, '123456');
      const resend = await post('/auth/login/resend', {
        attemptId: UNUSED_UUID,
      });

      expect(confirm.statusCode).toBe(400);
      expect(confirm.json()).toMatchObject({ code: 'invalid_confirmation' });
      expect(resend.statusCode).toBe(400);
      expect(resend.json()).toMatchObject({ code: 'invalid_confirmation' });
    });
  });
});
