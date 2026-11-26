import { ValidationPipe } from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { ThrottlerModule } from '@nestjs/throttler';

const SKIP = 'THROTTLER:SKIP';

import { validationPipeOptions } from '@/core/app/validation';

import { RegistrationController } from '@/modules/registration/registration.controller';
import { RegistrationAuditService } from '@/modules/registration/registration-audit.service';
import {
  AttemptsExhaustedError,
  EmailTakenError,
  InvalidConfirmationError,
  MailUnavailableError,
  ResendTooSoonError,
} from '@/modules/registration/registration.errors';
import { ConfirmationService } from '@/modules/registration/confirmation.service';
import { RegistrationService } from '@/modules/registration/registration.service';

const ATTEMPT_ID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const TOKEN = 'A'.repeat(43);
const REGISTRATION_LIMIT = 3;

const confirmationBody = {
  confirmationRequired: true,
  method: 'otp',
  attemptId: ATTEMPT_ID,
  expiresInSeconds: 600,
  resendAfterSeconds: 60,
};

describe('RegistrationController (HTTP, mocked service)', () => {
  let app: NestFastifyApplication;
  const service = {
    register: jest.fn(),
    confirmOtp: jest.fn(),
    confirmLink: jest.fn(),
    resend: jest.fn(),
  };
  const audit = { registrationAttempt: jest.fn() };

  beforeEach(async () => {
    Object.values(service).forEach((fn) => fn.mockReset());
    audit.registrationAttempt.mockReset();

    const moduleRef = await Test.createTestingModule({
      imports: [
        ThrottlerModule.forRoot([
          // Mirrors core/throttler: a generous default plus the named registration limit.
          { name: 'default', ttl: 60_000, limit: 1000 },
          { name: 'registration', ttl: 60_000, limit: REGISTRATION_LIMIT },
        ]),
      ],
      controllers: [RegistrationController],
      providers: [
        { provide: RegistrationService, useValue: service },
        { provide: ConfirmationService, useValue: service },
        { provide: RegistrationAuditService, useValue: audit },
      ],
    }).compile();

    app = moduleRef.createNestApplication<NestFastifyApplication>(
      new FastifyAdapter(),
    );
    app.useGlobalPipes(new ValidationPipe(validationPipeOptions));
    await app.init();
    await app.getHttpAdapter().getInstance().ready();
  });

  afterEach(() => app.close());

  const post = (url: string, payload?: unknown, rawBody?: string) =>
    app.inject({
      method: 'POST',
      url,
      headers: { 'content-type': 'application/json' },
      payload: rawBody ?? JSON.stringify(payload),
    });

  describe('POST /registration', () => {
    const valid = { email: 'user@example.com', password: 'abcdefg1' };

    it('answers 201 with the active-user body', async () => {
      service.register.mockResolvedValue({
        status: 201,
        body: { id: 'u1', email: 'user@example.com', status: 'active' },
      });

      const res = await post('/registration', valid);

      expect(res.statusCode).toBe(201);
      expect(res.json()).toEqual({
        id: 'u1',
        email: 'user@example.com',
        status: 'active',
      });
    });

    it('answers 202 with the confirmation-required body', async () => {
      service.register.mockResolvedValue({
        status: 202,
        body: confirmationBody,
      });

      const res = await post('/registration', valid);

      expect(res.statusCode).toBe(202);
      expect(res.json()).toEqual(confirmationBody);
    });

    it('hands the service a normalized email and an untouched password', async () => {
      service.register.mockResolvedValue({ status: 201, body: {} });

      await post('/registration', {
        email: '  User@Example.COM ',
        password: ' abcdefg1 ',
      });

      expect(service.register).toHaveBeenCalledWith({
        email: 'user@example.com',
        password: ' abcdefg1 ',
      });
    });

    it('strips unknown fields', async () => {
      service.register.mockResolvedValue({ status: 201, body: {} });

      await post('/registration', { ...valid, role: 'admin' });

      expect(service.register).toHaveBeenCalledWith(valid);
    });

    it.each([
      ['empty object', {}],
      ['numeric email', { email: 1, password: 'abcdefg1' }],
      ['array email', { email: ['a@b.co'], password: 'abcdefg1' }],
      ['numeric password', { email: 'a@b.co', password: 12345678 }],
      ['array password', { email: 'a@b.co', password: [] }],
      ['password without digit', { email: 'a@b.co', password: 'abcdefgh' }],
      ['password without letter', { email: 'a@b.co', password: '12345678' }],
      ['blank password', { email: 'a@b.co', password: '        ' }],
      [
        'password over 72 bytes',
        { email: 'a@b.co', password: 'a'.repeat(72) + '1' },
      ],
      ['null body', null],
    ])('answers 400 for %s and never calls the service', async (_n, body) => {
      const res = await post('/registration', body);

      expect(res.statusCode).toBe(400);
      expect(service.register).not.toHaveBeenCalled();
    });

    it('answers 400 for malformed JSON and for an empty body', async () => {
      expect(
        (await post('/registration', undefined, '{"email":')).statusCode,
      ).toBe(400);
      expect((await post('/registration', undefined, '')).statusCode).toBe(400);
      expect(service.register).not.toHaveBeenCalled();
    });

    it('audits a validation failure without the body', async () => {
      await post('/registration', {
        email: 'nope',
        password: 'hunter2-secret',
      });

      expect(audit.registrationAttempt).toHaveBeenCalledWith('failure', {
        reason: 'VALIDATION',
      });
      expect(
        JSON.stringify(audit.registrationAttempt.mock.calls),
      ).not.toContain('hunter2-secret');
    });

    it('maps a duplicate email to 409 with a machine-readable code', async () => {
      service.register.mockRejectedValue(new EmailTakenError());

      const res = await post('/registration', valid);

      expect(res.statusCode).toBe(409);
      expect(res.json()).toMatchObject({ code: 'EMAIL_TAKEN' });
    });

    it('maps a mail outage to 503', async () => {
      service.register.mockRejectedValue(new MailUnavailableError());

      const res = await post('/registration', valid);

      expect(res.statusCode).toBe(503);
      expect(res.json()).toMatchObject({ code: 'MAIL_UNAVAILABLE' });
    });

    it('rate limits per IP after the configured number of requests', async () => {
      service.register.mockResolvedValue({ status: 201, body: {} });

      const statuses: number[] = [];
      for (let i = 0; i <= REGISTRATION_LIMIT; i++) {
        statuses.push((await post('/registration', valid)).statusCode);
      }

      expect(statuses).toEqual([201, 201, 201, 429]);
    });
  });

  describe('POST /registration/confirm/otp', () => {
    const valid = { attemptId: ATTEMPT_ID, code: '012345' };

    it('answers 200 with the activated user', async () => {
      service.confirmOtp.mockResolvedValue({
        id: 'u1',
        email: 'a@b.co',
        status: 'active',
      });

      const res = await post('/registration/confirm/otp', valid);

      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({
        id: 'u1',
        email: 'a@b.co',
        status: 'active',
      });
    });

    it.each([
      ['short code', { attemptId: ATTEMPT_ID, code: '12345' }],
      ['numeric code', { attemptId: ATTEMPT_ID, code: 123456 }],
      ['bad attempt id', { attemptId: 'x', code: '123456' }],
      ['empty', {}],
    ])('answers 400 for %s', async (_n, body) => {
      const res = await post('/registration/confirm/otp', body);

      expect(res.statusCode).toBe(400);
      expect(service.confirmOtp).not.toHaveBeenCalled();
    });

    it('maps failures to 400 with distinct codes', async () => {
      service.confirmOtp.mockRejectedValueOnce(new InvalidConfirmationError());
      service.confirmOtp.mockRejectedValueOnce(new AttemptsExhaustedError());

      const invalid = await post('/registration/confirm/otp', valid);
      const exhausted = await post('/registration/confirm/otp', valid);

      expect(invalid.statusCode).toBe(400);
      expect(invalid.json()).toMatchObject({ code: 'INVALID_CONFIRMATION' });
      expect(exhausted.statusCode).toBe(400);
      expect(exhausted.json()).toMatchObject({ code: 'ATTEMPTS_EXHAUSTED' });
    });
  });

  describe('POST /registration/confirm/link', () => {
    it('answers 200 with the activated user', async () => {
      service.confirmLink.mockResolvedValue({
        id: 'u1',
        email: 'a@b.co',
        status: 'active',
      });

      const res = await post('/registration/confirm/link', { token: TOKEN });

      expect(res.statusCode).toBe(200);
      expect(service.confirmLink).toHaveBeenCalledWith({ token: TOKEN });
    });

    it.each([
      ['short token', { token: 'A'.repeat(42) }],
      ['array token', { token: [TOKEN] }],
      ['empty', {}],
    ])('answers 400 for %s', async (_n, body) => {
      const res = await post('/registration/confirm/link', body);

      expect(res.statusCode).toBe(400);
      expect(service.confirmLink).not.toHaveBeenCalled();
    });
  });

  describe('POST /registration/resend', () => {
    it('answers 202 with the confirmation-required body', async () => {
      service.resend.mockResolvedValue(confirmationBody);

      const res = await post('/registration/resend', { email: ' P@X.io ' });

      expect(res.statusCode).toBe(202);
      expect(res.json()).toEqual(confirmationBody);
      expect(service.resend).toHaveBeenCalledWith({ email: 'p@x.io' });
    });

    it('answers 429 with Retry-After when resent too soon', async () => {
      service.resend.mockRejectedValue(new ResendTooSoonError(42));

      const res = await post('/registration/resend', { email: 'p@x.io' });

      expect(res.statusCode).toBe(429);
      expect(res.headers['retry-after']).toBe('42');
      expect(res.json()).toMatchObject({
        code: 'RESEND_TOO_SOON',
        retryAfterSeconds: 42,
      });
    });

    it('answers 400 for a bad email', async () => {
      const res = await post('/registration/resend', { email: 'nope' });

      expect(res.statusCode).toBe(400);
      expect(service.resend).not.toHaveBeenCalled();
    });

    it('has its own rate limit counter, separate from register', async () => {
      service.register.mockResolvedValue({ status: 201, body: {} });
      service.resend.mockResolvedValue(confirmationBody);
      for (let i = 0; i < REGISTRATION_LIMIT; i++) {
        await post('/registration', {
          email: 'user@example.com',
          password: 'abcdefg1',
        });
      }

      const res = await post('/registration/resend', { email: 'p@x.io' });

      expect(res.statusCode).toBe(202);
    });

    it('rate limits per IP after the configured number of requests', async () => {
      service.resend.mockResolvedValue(confirmationBody);

      const statuses: number[] = [];
      for (let i = 0; i <= REGISTRATION_LIMIT; i++) {
        statuses.push(
          (await post('/registration/resend', { email: 'p@x.io' })).statusCode,
        );
      }

      expect(statuses).toEqual([202, 202, 202, 429]);
    });
  });

  describe('throttler isolation', () => {
    it.each(['register', 'resend'] as const)(
      '%s skips the default and auth throttlers',
      (method) => {
        const handler = RegistrationController.prototype[method];

        expect(Reflect.getMetadata(`${SKIP}default`, handler)).toBe(true);
        expect(Reflect.getMetadata(`${SKIP}auth`, handler)).toBe(true);
        expect(Reflect.getMetadata(`${SKIP}registration`, handler)).not.toBe(
          true,
        );
      },
    );
  });
});
