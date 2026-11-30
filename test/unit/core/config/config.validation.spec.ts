import { readFileSync } from 'fs';
import { join } from 'path';
import { parse } from 'dotenv';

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
  JWT_ACCESS_SECRET: 'a'.repeat(32),
  JWT_REFRESH_SECRET: 'b'.repeat(32),
  LOGIN_CHALLENGE_HMAC_KEY: 'c'.repeat(32),
  JWT_ISSUER: 'mnt',
  JWT_AUDIENCE: 'mnt-web',
  LOGIN_LINK_BASE_URL: 'https://app.example.com/confirm-login',
  PUBLIC_API_BASE_URL: 'https://api.example.com',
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

describe('configValidationSchema (auth)', () => {
  it('applies auth defaults', () => {
    const result = validate();

    expect(result.error).toBeUndefined();
    const config = result.value as Config;
    expect(config.LOGIN_EMAIL_CONFIRMATION_ENABLED).toBe(false);
    expect(config.LOGIN_EMAIL_CONFIRMATION_METHOD).toBe('otp');
    expect(config.AUTH_THROTTLE_TTL).toBe(60000);
    expect(config.AUTH_THROTTLE_LIMIT).toBe(10);
    expect(config.FRONTEND_ORIGIN).toBe('');
    expect(config.AUTH_COOKIE_CROSS_SITE).toBe(false);
  });

  describe.each([
    'JWT_ACCESS_SECRET',
    'JWT_REFRESH_SECRET',
    'LOGIN_CHALLENGE_HMAC_KEY',
  ])('%s', (key) => {
    it('is rejected when missing', () => {
      expect(without(key as keyof typeof validEnv).error?.message).toContain(
        key,
      );
    });

    it('is rejected when empty', () => {
      expect(validate({ [key]: '' }).error).toBeDefined();
    });

    it('is rejected at 31 bytes', () => {
      expect(validate({ [key]: 'z'.repeat(31) }).error).toBeDefined();
    });

    it('is accepted at 32 bytes', () => {
      expect(validate({ [key]: 'z'.repeat(32) }).error).toBeUndefined();
    });

    it('counts bytes, not characters', () => {
      expect(validate({ [key]: 'я'.repeat(16) }).error).toBeUndefined();
      expect(validate({ [key]: 'я'.repeat(15) }).error).toBeDefined();
    });
  });

  it('rejects equal access and refresh secrets', () => {
    expect(
      validate({ JWT_REFRESH_SECRET: validEnv.JWT_ACCESS_SECRET }).error,
    ).toBeDefined();
  });

  it('rejects an HMAC key equal to either JWT secret', () => {
    expect(
      validate({ LOGIN_CHALLENGE_HMAC_KEY: validEnv.JWT_ACCESS_SECRET }).error,
    ).toBeDefined();
    expect(
      validate({ LOGIN_CHALLENGE_HMAC_KEY: validEnv.JWT_REFRESH_SECRET }).error,
    ).toBeDefined();
  });

  it.each([
    'JWT_ACCESS_SECRET',
    'JWT_REFRESH_SECRET',
    'LOGIN_CHALLENGE_HMAC_KEY',
  ] as const)('rejects a CONFIRMATION_HMAC_SECRET equal to %s', (key) => {
    const { error } = validate({ CONFIRMATION_HMAC_SECRET: validEnv[key] });
    expect(error?.details[0].path).toEqual(['CONFIRMATION_HMAC_SECRET']);
  });

  it.each(['JWT_ISSUER', 'JWT_AUDIENCE', 'LOGIN_LINK_BASE_URL'])(
    'requires non-empty %s',
    (key) => {
      expect(without(key as keyof typeof validEnv).error).toBeDefined();
      expect(validate({ [key]: '' }).error).toBeDefined();
    },
  );

  it('rejects unknown LOGIN_EMAIL_CONFIRMATION_METHOD', () => {
    expect(
      validate({ LOGIN_EMAIL_CONFIRMATION_METHOD: 'sms' }).error,
    ).toBeDefined();
  });

  it('accepts an exact FRONTEND_ORIGIN', () => {
    expect(
      validate({ FRONTEND_ORIGIN: 'https://app.example:8443' }).error,
    ).toBeUndefined();
  });

  it.each(['https://app.example/', 'https://app.example/app', '*'])(
    'rejects FRONTEND_ORIGIN %s',
    (value) => {
      expect(validate({ FRONTEND_ORIGIN: value }).error).toBeDefined();
    },
  );

  it('rejects the copied .env.example (secrets are empty)', () => {
    const env = parse(
      readFileSync(join(__dirname, '../../../../.env.example')),
    );
    const { error } = configValidationSchema.validate(env, {
      abortEarly: false,
    });

    expect(error?.message).toContain('JWT_ACCESS_SECRET');
    expect(error?.message).toContain('JWT_REFRESH_SECRET');
    expect(error?.message).toContain('LOGIN_CHALLENGE_HMAC_KEY');
  });
});

describe('configValidationSchema (rbac)', () => {
  it("RBAC_BOOTSTRAP_ADMIN_USER_ID 'not-a-uuid' is rejected", () => {
    expect(
      validate({ RBAC_BOOTSTRAP_ADMIN_USER_ID: 'not-a-uuid' }).error,
    ).toBeDefined();
  });

  it('RBAC_BOOTSTRAP_ADMIN_USER_ID empty is allowed', () => {
    const result = validate({ RBAC_BOOTSTRAP_ADMIN_USER_ID: '' });

    expect(result.error).toBeUndefined();
    expect((result.value as Config).RBAC_BOOTSTRAP_ADMIN_USER_ID).toBe('');
  });

  it('RBAC_BOOTSTRAP_ADMIN_USER_ID defaults to empty and accepts a uuid', () => {
    expect((validate().value as Config).RBAC_BOOTSTRAP_ADMIN_USER_ID).toBe('');
    expect(
      validate({
        RBAC_BOOTSTRAP_ADMIN_USER_ID: '0b6f8f0e-3c1a-4d2e-9f5a-7b8c9d0e1f2a',
      }).error,
    ).toBeUndefined();
  });
});

const s3Env = {
  OBJECT_STORAGE_S3_BUCKET: 'bucket',
  OBJECT_STORAGE_S3_REGION: 'eu-central-1',
};

describe('configValidationSchema (object storage)', () => {
  it('defaults the driver to local and the dir to var/object-storage', () => {
    const result = validate();

    expect(result.error).toBeUndefined();
    const config = result.value as Config;
    expect(config.OBJECT_STORAGE_DRIVER).toBe('local');
    expect(config.OBJECT_STORAGE_LOCAL_DIR).toBe('var/object-storage');
  });

  it('rejects local storage in production', () => {
    const { error } = validate({
      NODE_ENV: 'production',
      OBJECT_STORAGE_DRIVER: 'local',
    });

    expect(error).toBeDefined();
  });

  it('accepts s3 in production and rejects unknown drivers', () => {
    expect(
      validate({
        NODE_ENV: 'production',
        OBJECT_STORAGE_DRIVER: 's3',
        ...s3Env,
      }).error,
    ).toBeUndefined();
    expect(validate({ OBJECT_STORAGE_DRIVER: 'gcs' }).error).toBeDefined();
  });

  it('s3 requires bucket and region', () => {
    expect(validate({ OBJECT_STORAGE_DRIVER: 's3' }).error).toBeDefined();
    expect(
      validate({
        OBJECT_STORAGE_DRIVER: 's3',
        OBJECT_STORAGE_S3_BUCKET: 'bucket',
      }).error,
    ).toBeDefined();
    expect(
      validate({
        OBJECT_STORAGE_DRIVER: 's3',
        OBJECT_STORAGE_S3_REGION: 'eu-central-1',
      }).error,
    ).toBeDefined();
    expect(
      validate({
        NODE_ENV: 'production',
        OBJECT_STORAGE_DRIVER: 's3',
        OBJECT_STORAGE_S3_BUCKET: '',
        OBJECT_STORAGE_S3_REGION: 'eu-central-1',
      }).error,
    ).toBeDefined();
  });

  it('does not require bucket and region for the local driver', () => {
    expect(
      validate({
        OBJECT_STORAGE_S3_BUCKET: '',
        OBJECT_STORAGE_S3_REGION: '',
      }).error,
    ).toBeUndefined();
  });

  it('applies s3 defaults and validates the endpoint', () => {
    const result = validate({ OBJECT_STORAGE_DRIVER: 's3', ...s3Env });
    expect(result.error).toBeUndefined();
    const config = result.value as Config;
    expect(config.OBJECT_STORAGE_S3_FORCE_PATH_STYLE).toBe(false);
    expect(
      validate({
        OBJECT_STORAGE_DRIVER: 's3',
        ...s3Env,
        OBJECT_STORAGE_S3_ENDPOINT: 'http://localhost:9000',
        OBJECT_STORAGE_S3_FORCE_PATH_STYLE: 'true',
      }).error,
    ).toBeUndefined();
    expect(
      validate({
        OBJECT_STORAGE_DRIVER: 's3',
        ...s3Env,
        OBJECT_STORAGE_S3_ENDPOINT: 'not a uri',
      }).error,
    ).toBeDefined();
  });

  it('access key without secret is rejected, and vice versa', () => {
    const base = { OBJECT_STORAGE_DRIVER: 's3', ...s3Env };
    expect(
      validate({ ...base, OBJECT_STORAGE_S3_ACCESS_KEY_ID: 'id' }).error,
    ).toBeDefined();
    expect(
      validate({ ...base, OBJECT_STORAGE_S3_SECRET_ACCESS_KEY: 'secret' })
        .error,
    ).toBeDefined();
    expect(
      validate({
        ...base,
        OBJECT_STORAGE_S3_ACCESS_KEY_ID: 'id',
        OBJECT_STORAGE_S3_SECRET_ACCESS_KEY: 'secret',
      }).error,
    ).toBeUndefined();
    expect(
      validate({
        ...base,
        OBJECT_STORAGE_S3_ACCESS_KEY_ID: '',
        OBJECT_STORAGE_S3_SECRET_ACCESS_KEY: '',
      }).error,
    ).toBeUndefined();
  });
});

describe('configValidationSchema (public api url)', () => {
  it('PUBLIC_API_BASE_URL must be https', () => {
    expect(validate({ PUBLIC_API_BASE_URL: 'http://x' }).error).toBeDefined();
    expect(validate({ PUBLIC_API_BASE_URL: 'nope' }).error).toBeDefined();
    expect(without('PUBLIC_API_BASE_URL').error).toBeDefined();
    expect(validate().error).toBeUndefined();
  });

  it.each(['https://x/?a=1', 'https://x/#frag', 'https://x/api?'])(
    'PUBLIC_API_BASE_URL rejects query or fragment: %s',
    (url) => {
      expect(validate({ PUBLIC_API_BASE_URL: url }).error).toBeDefined();
    },
  );
});
