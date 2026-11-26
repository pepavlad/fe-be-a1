import { Logger } from '@nestjs/common';

import { RegistrationAuditService } from '@/modules/registration/registration-audit.service';
import { ConfirmationMethod } from '@/modules/registration/registration.constants';

const SECRETS = {
  password: 'hunter2-password',
  passwordHash: '$2b$12$hashhashhashhash',
  code: '913377',
  token: 'tok-AbCdEf-link-token',
  body: '{"email":"alice@example.com","password":"hunter2-password"}',
};

describe('RegistrationAuditService', () => {
  let audit: RegistrationAuditService;
  let lines: string[];
  let logSpy: jest.SpyInstance;
  let warnSpy: jest.SpyInstance;

  beforeEach(() => {
    lines = [];
    const capture = (message: unknown) => {
      lines.push(String(message));
    };
    logSpy = jest.spyOn(Logger.prototype, 'log').mockImplementation(capture);
    warnSpy = jest.spyOn(Logger.prototype, 'warn').mockImplementation(capture);
    audit = new RegistrationAuditService();
  });

  afterEach(() => jest.restoreAllMocks());

  function callEverything(): void {
    // Extra keys simulate a careless caller passing a whole request/entity.
    audit.registrationAttempt('success', {
      email: 'alice@example.com',
      userId: 'u1',
      ...SECRETS,
    } as never);
    audit.registrationAttempt('failure', {
      email: 'alice@example.com',
      reason: 'EMAIL_TAKEN',
      ...SECRETS,
    } as never);
    audit.confirmationSent({
      userId: 'u1',
      method: ConfirmationMethod.Otp,
      ...SECRETS,
    } as never);
    audit.confirmation('success', {
      attemptId: 'a1',
      userId: 'u1',
      ...SECRETS,
    } as never);
    audit.confirmation('failure', {
      attemptId: 'a1',
      reason: 'INVALID_CONFIRMATION',
      ...SECRETS,
    } as never);
  }

  it('logs one line per event', () => {
    callEverything();

    expect(lines).toHaveLength(5);
  });

  it('never logs password, hash, code, token or the request body', () => {
    callEverything();

    const output = lines.join('\n');
    for (const secret of Object.values(SECRETS)) {
      expect(output).not.toContain(secret);
    }
  });

  it('masks the email local part', () => {
    callEverything();

    const output = lines.join('\n');
    expect(output).not.toContain('alice');
    expect(output).toContain('a***@example.com');
  });

  it('records outcome, reason and ids', () => {
    audit.confirmation('failure', {
      attemptId: 'a1',
      reason: 'ATTEMPTS_EXHAUSTED',
    });

    const entry = JSON.parse(lines[0]) as Record<string, unknown>;
    expect(entry).toMatchObject({
      event: 'registration.confirmation',
      outcome: 'failure',
      attemptId: 'a1',
      reason: 'ATTEMPTS_EXHAUSTED',
    });
  });

  it('logs a send failure at warn level with ids and method only', () => {
    audit.confirmationSendFailed({
      userId: 'u1',
      method: ConfirmationMethod.MagicLink,
      ...SECRETS,
    } as never);

    expect(warnSpy).toHaveBeenCalledTimes(1);
    const entry = JSON.parse(lines[0]) as Record<string, unknown>;
    expect(entry).toMatchObject({
      event: 'registration.confirmation_send_failed',
      outcome: 'failure',
      userId: 'u1',
      method: 'magic_link',
    });
    for (const secret of Object.values(SECRETS)) {
      expect(lines[0]).not.toContain(secret);
    }
  });

  it('logs failures at warn level and successes at log level', () => {
    audit.registrationAttempt('failure', { reason: 'EMAIL_TAKEN' });
    audit.registrationAttempt('success', { userId: 'u1' });

    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(logSpy).toHaveBeenCalledTimes(1);
  });
});
