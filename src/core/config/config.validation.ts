import Joi from 'joi';

import { Config } from './config.types';

const MIN_SECRET_BYTES = 32;

const secret = () =>
  Joi.string()
    .required()
    .custom((value: string, helpers) =>
      Buffer.byteLength(value, 'utf8') < MIN_SECRET_BYTES
        ? helpers.message({
            custom: `"{{#label}}" must be at least ${MIN_SECRET_BYTES} bytes`,
          })
        : value,
    );

export const configValidationSchema = Joi.object<Config>({
  PORT: Joi.number().port().required(),
  NODE_ENV: Joi.string().valid('development', 'production').required(),

  /**
   * Cookie secret
   */
  COOKIE_SECRET: Joi.string().required(),

  /**
   * Health check options
   */
  HEALTH_CHECK_ENABLED: Joi.boolean().optional().default(false),

  /**
   * Throttler options
   */
  THROTTLE_GLOBAL_TTL: Joi.number().optional().default(10000),
  THROTTLE_GLOBAL_LIMIT: Joi.number().optional().default(10),

  /**
   * Reverse proxy: trust X-Forwarded-For (only if the proxy overwrites it)
   */
  TRUST_PROXY: Joi.boolean().optional().default(false),

  /**
   * Registration options
   */
  REGISTRATION_CONFIRMATION_ENABLED: Joi.boolean().optional().default(false),
  REGISTRATION_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .optional()
    .default('otp'),
  REGISTRATION_THROTTLE_TTL: Joi.number().optional().default(60000),
  REGISTRATION_THROTTLE_LIMIT: Joi.number().optional().default(5),

  /**
   * Email confirmation secrets and links
   */
  // Must differ from every auth secret, so one leaked key never serves two purposes.
  CONFIRMATION_HMAC_SECRET: Joi.string()
    .min(32)
    .required()
    .invalid(
      Joi.ref('JWT_ACCESS_SECRET'),
      Joi.ref('JWT_REFRESH_SECRET'),
      Joi.ref('LOGIN_CHALLENGE_HMAC_KEY'),
    ),
  CONFIRMATION_LINK_BASE_URL: Joi.string().uri().required(),

  /**
   * Login, JWT and auth options
   */
  LOGIN_EMAIL_CONFIRMATION_ENABLED: Joi.boolean().optional().default(false),
  LOGIN_EMAIL_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .optional()
    .default('otp'),
  JWT_ACCESS_SECRET: secret(),
  JWT_REFRESH_SECRET: secret().invalid(Joi.ref('JWT_ACCESS_SECRET')),
  LOGIN_CHALLENGE_HMAC_KEY: secret().invalid(
    Joi.ref('JWT_ACCESS_SECRET'),
    Joi.ref('JWT_REFRESH_SECRET'),
  ),
  JWT_ISSUER: Joi.string().required(),
  JWT_AUDIENCE: Joi.string().required(),
  LOGIN_LINK_BASE_URL: Joi.string().uri().required(),
  PUBLIC_API_BASE_URL: Joi.string()
    .uri({ scheme: ['https'] })
    .pattern(/^[^?#]*$/)
    .required(),
  AUTH_THROTTLE_TTL: Joi.number().optional().default(60000),
  AUTH_THROTTLE_LIMIT: Joi.number().optional().default(10),
  FRONTEND_ORIGIN: Joi.string()
    .allow('')
    .optional()
    .default('')
    .custom((value: string, helpers) => {
      if (value === '') return value;
      try {
        if (new URL(value).origin === value) return value;
      } catch {
        // fall through to the error below
      }
      return helpers.message({
        custom: '"{{#label}}" must be an exact origin like https://app.example',
      });
    }),
  AUTH_COOKIE_CROSS_SITE: Joi.boolean().optional().default(false),

  /**
   * RBAC options
   */
  RBAC_BOOTSTRAP_ADMIN_USER_ID: Joi.string()
    .guid()
    .allow('')
    .optional()
    .default(''),

  /**
   * Object storage: `local` is for one development instance only
   */
  OBJECT_STORAGE_DRIVER: Joi.when('NODE_ENV', {
    is: 'production',
    then: Joi.string().valid('s3').required(),
    otherwise: Joi.string().valid('local', 's3').optional().default('local'),
  }),
  OBJECT_STORAGE_LOCAL_DIR: Joi.string()
    .optional()
    .default('var/object-storage'),
  OBJECT_STORAGE_S3_BUCKET: Joi.when('OBJECT_STORAGE_DRIVER', {
    is: 's3',
    then: Joi.string().required(),
    otherwise: Joi.string().allow('').optional(),
  }),
  OBJECT_STORAGE_S3_REGION: Joi.when('OBJECT_STORAGE_DRIVER', {
    is: 's3',
    then: Joi.string().required(),
    otherwise: Joi.string().allow('').optional(),
  }),
  OBJECT_STORAGE_S3_ENDPOINT: Joi.string().uri().allow('').optional(),
  OBJECT_STORAGE_S3_FORCE_PATH_STYLE: Joi.boolean().optional().default(false),
  OBJECT_STORAGE_S3_ACCESS_KEY_ID: Joi.string().allow('').optional(),
  OBJECT_STORAGE_S3_SECRET_ACCESS_KEY: Joi.string().allow('').optional(),

  /**
   * SMTP options
   */
  SMTP_HOST: Joi.string().required(),
  SMTP_PORT: Joi.number().port().required(),
  SMTP_USER: Joi.string().allow('').optional(),
  SMTP_PASSWORD: Joi.string().allow('').optional(),
  MAIL_FROM: Joi.string().required(),

  /**
   * PostgreSQL database options
   */
  POSTGRES_HOST: Joi.string().hostname().required(),
  POSTGRES_PORT: Joi.number().port().required(),
  POSTGRES_USER: Joi.string().required(),
  POSTGRES_PASSWORD: Joi.string().required(),
  POSTGRES_DB: Joi.string().required(),
  POSTGRES_SYNCHRONIZE: Joi.boolean().optional().default(false),
  POSTGRES_LOGGING: Joi.boolean().optional().default(false),
  POSTGRES_MIGRATIONS_RUN: Joi.boolean().optional().default(false),
}).custom((value: Record<string, unknown>, helpers) => {
  const hasId = Boolean(value.OBJECT_STORAGE_S3_ACCESS_KEY_ID);
  const hasSecret = Boolean(value.OBJECT_STORAGE_S3_SECRET_ACCESS_KEY);
  if (hasId !== hasSecret) {
    return helpers.message({
      custom:
        'OBJECT_STORAGE_S3_ACCESS_KEY_ID and OBJECT_STORAGE_S3_SECRET_ACCESS_KEY must be set together',
    });
  }
  return value;
});
