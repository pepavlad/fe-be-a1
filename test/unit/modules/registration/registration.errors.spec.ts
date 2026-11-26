import {
  AttemptsExhaustedError,
  EmailTakenError,
  InvalidConfirmationError,
  MailUnavailableError,
  ResendTooSoonError,
} from '@/modules/registration/registration.errors';

describe('registration errors', () => {
  it.each([
    [new EmailTakenError(), 409, 'EMAIL_TAKEN'],
    [new InvalidConfirmationError(), 400, 'INVALID_CONFIRMATION'],
    [new AttemptsExhaustedError(), 400, 'ATTEMPTS_EXHAUSTED'],
    [new ResendTooSoonError(42), 429, 'RESEND_TOO_SOON'],
    [new MailUnavailableError(), 503, 'MAIL_UNAVAILABLE'],
  ])('%p maps to status %i with code %s', (error, status, code) => {
    expect(error.getStatus()).toBe(status);
    expect(error.getResponse()).toMatchObject({ statusCode: status, code });
  });

  it('ResendTooSoonError exposes retryAfterSeconds in the body', () => {
    const error = new ResendTooSoonError(42);

    expect(error.retryAfterSeconds).toBe(42);
    expect(error.getResponse()).toMatchObject({ retryAfterSeconds: 42 });
  });
});
