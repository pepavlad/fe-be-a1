import { Config } from '@/core/config/config.types';
import { configValidationSchema } from '@/core/config/config.validation';

const validEnv = {
  PORT: '3000',
  NODE_ENV: 'development',
  COOKIE_SECRET: 'cookie-secret',
  POSTGRES_HOST: 'localhost',
  POSTGRES_PORT: '5432',
  POSTGRES_USER: 'postgres',
  POSTGRES_PASSWORD: 'postgres',
  POSTGRES_DB: 'mnt',
  CONFIRMATION_HMAC_SECRET: 'x'.repeat(32),
  CONFIRMATION_LINK_BASE_URL: 'https://app.example.com/confirm',
  SMTP_HOST: 'localhost',
  SMTP_PORT: '1025',
  SMTP_USER: 'user',
  SMTP_PASSWORD: 'pass',
  MAIL_FROM: 'noreply@example.com',
};

const validate = (overrides: Record<string, unknown> = {}) =>
  configValidationSchema.validate({ ...validEnv, ...overrides });

const without = (key: keyof typeof validEnv) =>
  configValidationSchema.validate(
    Object.fromEntries(
      Object.entries(validEnv).filter(([name]) => name !== key),
    ),
  );

describe('configValidationSchema (registration)', () => {
  it('applies registration defaults when optional vars are absent', () => {
    const result = validate();

    expect(result.error).toBeUndefined();
    const config = result.value as Config;
    expect(config.REGISTRATION_CONFIRMATION_ENABLED).toBe(false);
    expect(config.REGISTRATION_CONFIRMATION_METHOD).toBe('otp');
    expect(config.REGISTRATION_THROTTLE_TTL).toBe(60000);
    expect(config.REGISTRATION_THROTTLE_LIMIT).toBe(5);
    expect(config.TRUST_PROXY).toBe(false);
  });

  it('rejects unknown REGISTRATION_CONFIRMATION_METHOD', () => {
    const { error } = validate({ REGISTRATION_CONFIRMATION_METHOD: 'sms' });

    expect(error).toBeDefined();
  });

  it('accepts magic_link as REGISTRATION_CONFIRMATION_METHOD', () => {
    const { error } = validate({
      REGISTRATION_CONFIRMATION_METHOD: 'magic_link',
    });

    expect(error).toBeUndefined();
  });

  it('requires CONFIRMATION_HMAC_SECRET', () => {
    expect(without('CONFIRMATION_HMAC_SECRET').error).toBeDefined();
  });

  it('rejects a too short CONFIRMATION_HMAC_SECRET', () => {
    expect(validate({ CONFIRMATION_HMAC_SECRET: 'short' }).error).toBeDefined();
  });

  it('requires CONFIRMATION_LINK_BASE_URL as uri', () => {
    expect(
      validate({ CONFIRMATION_LINK_BASE_URL: 'not a url' }).error,
    ).toBeDefined();
    expect(without('CONFIRMATION_LINK_BASE_URL').error).toBeDefined();
  });

  it.each(['SMTP_HOST', 'SMTP_PORT', 'MAIL_FROM'] as const)(
    'requires %s',
    (key) => {
      expect(without(key).error).toBeDefined();
    },
  );

  it("TRUST_PROXY defaults to false and accepts 'true'", () => {
    expect((validate().value as Config).TRUST_PROXY).toBe(false);
    expect(
      (validate({ TRUST_PROXY: 'true' }).value as Config).TRUST_PROXY,
    ).toBe(true);
  });
});
