/**
 * Runs before the e2e suites import AppModule (ConfigModule validates env at
 * import time). Order of precedence: real env > .env > the defaults below.
 */
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { config as loadDotenv } from 'dotenv';

loadDotenv({ quiet: true });

const defaults: Record<string, string> = {
  PORT: '3000',
  NODE_ENV: 'development',
  COOKIE_SECRET: 'e2e-cookie-secret',
  POSTGRES_HOST: 'localhost',
  POSTGRES_PORT: '5432',
  POSTGRES_USER: 'postgres',
  POSTGRES_PASSWORD: 'change-me',
  POSTGRES_DB: 'mnt_test',
  CONFIRMATION_HMAC_SECRET: 'e2e-hmac-secret-e2e-hmac-secret-e2e',
  CONFIRMATION_LINK_BASE_URL: 'http://localhost:4200/confirm-registration',
  JWT_ACCESS_SECRET: 'e2e-jwt-access-secret-e2e-jwt-access-secret',
  JWT_REFRESH_SECRET: 'e2e-jwt-refresh-secret-e2e-jwt-refresh-secret',
  LOGIN_CHALLENGE_HMAC_KEY: 'e2e-login-challenge-key-e2e-login-challenge-key',
  JWT_ISSUER: 'mnt-e2e',
  JWT_AUDIENCE: 'mnt-e2e-web',
  LOGIN_LINK_BASE_URL: 'http://localhost:4200/confirm-login',
  PUBLIC_API_BASE_URL: 'https://api.example.test',
  SMTP_HOST: 'localhost',
  SMTP_PORT: '1025',
  MAIL_FROM: 'noreply@example.com',
};

for (const [key, value] of Object.entries(defaults)) {
  process.env[key] ??= value;
}

// The e2e suite TRUNCATEs users and registration_attempts before every test.
// Never let it near a development database that .env may point at.
const database = process.env.POSTGRES_DB ?? '';
if (!database.endsWith('_test')) {
  throw new Error(
    `Refusing to run e2e: POSTGRES_DB="${database}" does not end with "_test". ` +
      'The suite truncates tables. Point POSTGRES_DB at a dedicated database, e.g. "mnt_test".',
  );
}

// Jest sets NODE_ENV=test, which the config schema (development|production) rejects.
process.env.NODE_ENV = 'development';

// Parallel-request tests must not trip the per-IP limit; limiting itself is
// covered by registration.controller.spec.ts.
process.env.REGISTRATION_THROTTLE_LIMIT = '1000';
process.env.AUTH_THROTTLE_LIMIT = '1000';
process.env.LOGIN_EMAIL_CONFIRMATION_ENABLED = 'false';
process.env.REGISTRATION_CONFIRMATION_ENABLED = 'false';
process.env.HEALTH_CHECK_ENABLED = 'false';
// The boot-time bootstrap must not use a real admin id from .env: that user is
// not in the test database, so boot would fail. Suites call run() themselves.
process.env.RBAC_BOOTSTRAP_ADMIN_USER_ID = '';
// Object storage: local driver on a fresh temp dir, never a path from .env.
process.env.OBJECT_STORAGE_DRIVER = 'local';
process.env.OBJECT_STORAGE_LOCAL_DIR = mkdtempSync(
  join(tmpdir(), 'mnt-e2e-storage-'),
);
