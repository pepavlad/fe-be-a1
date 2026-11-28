import {
  AttemptsExhaustedError,
  CsrfRejectedError,
  InvalidConfirmationError,
  InvalidCredentialsError,
  InvalidSessionError,
  MailUnavailableError,
  ResendTooSoonError,
  ServiceUnavailableError,
} from '@/modules/auth/auth.errors';

describe('auth errors', () => {
  const cases: [
    string,
    { getStatus(): number; getResponse(): unknown },
    number,
    string,
  ][] = [
    [
      'InvalidCredentials',
      new InvalidCredentialsError(),
      401,
      'invalid_credentials',
    ],
    [
      'InvalidSession',
      new InvalidSessionError('expired'),
      401,
      'invalid_session',
    ],
    [
      'InvalidConfirmation',
      new InvalidConfirmationError(),
      400,
      'invalid_confirmation',
    ],
    [
      'AttemptsExhausted',
      new AttemptsExhaustedError(),
      429,
      'attempts_exhausted',
    ],
    ['ResendTooSoon', new ResendTooSoonError(1), 429, 'resend_too_soon'],
    ['CsrfRejected', new CsrfRejectedError(), 403, 'csrf_rejected'],
    ['MailUnavailable', new MailUnavailableError(), 503, 'mail_unavailable'],
    [
      'ServiceUnavailable',
      new ServiceUnavailableError(),
      503,
      'service_unavailable',
    ],
  ];

  it.each(cases)('%s has status and code', (_n, err, status, code) => {
    expect(err.getStatus()).toBe(status);
    expect(err.getResponse()).toEqual(
      expect.objectContaining({ statusCode: status, code }),
    );
    expect(typeof (err.getResponse() as { message: unknown }).message).toBe(
      'string',
    );
  });

  it('InvalidSessionError keeps the reason out of the body', () => {
    expect(new InvalidSessionError('expired').getResponse()).toEqual({
      statusCode: 401,
      code: 'invalid_session',
      message: 'Invalid session',
    });
    expect(new InvalidSessionError('expired').reason).toBe('expired');
  });

  it('ResendTooSoonError carries retryAfterSeconds', () => {
    const err = new ResendTooSoonError(42);
    expect(err.retryAfterSeconds).toBe(42);
    expect(err.getResponse()).toEqual(
      expect.objectContaining({ retryAfterSeconds: 42 }),
    );
  });

  it('MailUnavailableError merges failure body', () => {
    const err = new MailUnavailableError({
      confirmationRequired: true,
      method: 'otp',
      attemptId: 'a',
      retryAfterSeconds: 5,
    } as never);
    expect(err.getResponse()).toEqual(
      expect.objectContaining({
        code: 'mail_unavailable',
        attemptId: 'a',
        retryAfterSeconds: 5,
      }),
    );
  });
});
