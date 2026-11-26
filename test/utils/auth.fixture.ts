/**
 * Shared unit-test wiring for the auth module specs. Lives under test/, which
 * the production build excludes.
 */
import { AuthConfig } from '@/modules/auth/auth.config';
import { LoginChallengeService } from '@/modules/auth/login-challenge.service';

import type { SentMail } from './mail';

export interface AuthFixtureOptions {
  config?: Record<string, unknown>;
}

export function createAuthFixture(options: AuthFixtureOptions = {}) {
  const configValues: Record<string, unknown> = {
    LOGIN_CHALLENGE_HMAC_KEY: 'k'.repeat(32),
    LOGIN_LINK_BASE_URL: 'https://app.example.com/confirm-login',
    LOGIN_EMAIL_CONFIRMATION_ENABLED: true,
    LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp',
    ...options.config,
  };
  const config = { get: jest.fn((key: string) => configValues[key]) };

  // Stands in for the users module's public UsersService.
  const users = {
    findById: jest.fn(),
    findByIdForUpdate: jest.fn(),
  };
  const attempts = {
    findOne: jest.fn(),
    update: jest.fn().mockResolvedValue(undefined),
    create: jest.fn((entity: object) => ({ ...entity })),
    save: jest.fn((entity: object) => Promise.resolve(entity)),
  };
  const tokens = {
    issuePair: jest.fn().mockReturnValue({
      accessToken: 'access-jwt',
      refreshToken: 'refresh-jwt',
    }),
  };
  const mailer = { send: jest.fn().mockResolvedValue(undefined) };

  const authConfig = new AuthConfig(config as never);
  const challenge = new LoginChallengeService(
    users as never,
    attempts as never,
    mailer as never,
    authConfig,
    tokens as never,
  );

  return {
    challenge,
    users,
    attempts,
    mailer,
    tokens,
    config,
    configValues,
    authConfig,
  };
}

/** The n-th mail handed to the MailService mock. */
export function sentMail(
  f: { mailer: { send: jest.Mock } },
  call = 0,
): SentMail {
  return (f.mailer.send.mock.calls[call] as unknown[])[0] as SentMail;
}
