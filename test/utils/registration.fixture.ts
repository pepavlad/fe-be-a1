/**
 * Shared unit-test wiring for the RegistrationService and ConfirmationService
 * specs. Lives under test/, which the production build excludes.
 */
import { ConfirmationDeliveryService } from '@/modules/registration/confirmation-delivery.service';
import { ConfirmationSecretsService } from '@/modules/registration/confirmation-secrets.service';
import { ConfirmationService } from '@/modules/registration/confirmation.service';
import { RegistrationAuditService } from '@/modules/registration/registration-audit.service';
import { RegistrationConfig } from '@/modules/registration/registration.config';
import { RegistrationService } from '@/modules/registration/registration.service';
import type { CreateUserInput } from '@/modules/users/users.types';

import type { SentMail } from './mail';

export interface FixtureOptions {
  config?: Record<string, unknown>;
  withRoleAssigner?: boolean;
}

export function createFixture(options: FixtureOptions = {}) {
  const configValues: Record<string, unknown> = {
    CONFIRMATION_HMAC_SECRET: 's'.repeat(32),
    CONFIRMATION_LINK_BASE_URL: 'https://app.example.com/confirm',
    REGISTRATION_CONFIRMATION_ENABLED: false,
    REGISTRATION_CONFIRMATION_METHOD: 'otp',
    ...options.config,
  };
  const config = { get: jest.fn((key: string) => configValues[key]) };

  // Stands in for the users module's public UsersService.
  const users = {
    existsByEmail: jest.fn().mockResolvedValue(false),
    findByEmail: jest.fn(),
    findById: jest.fn(),
    activate: jest.fn().mockResolvedValue(undefined),
    create: jest.fn((input: CreateUserInput) =>
      Promise.resolve({
        id: 'user-1',
        email: input.email,
        status: input.status,
        activatedAt: input.activatedAt,
      }),
    ),
  };
  const attempts = {
    findOne: jest.fn(),
    update: jest.fn().mockResolvedValue(undefined),
    create: jest.fn((entity: object) => ({ ...entity })),
    save: jest.fn((entity: object) => Promise.resolve(entity)),
  };
  const hasher = {
    hash: jest.fn((plain: string) => Promise.resolve(`hashed:${plain}`)),
    verify: jest.fn(),
  };
  const mailer = {
    send: jest.fn().mockResolvedValue(undefined),
  };
  const audit = {
    registrationAttempt: jest.fn(),
    confirmationSent: jest.fn(),
    confirmationSendFailed: jest.fn(),
    confirmation: jest.fn(),
  };
  const roleAssigner = {
    assignUserRole: jest.fn().mockResolvedValue(undefined),
  };
  const roleAssignerArg =
    options.withRoleAssigner === false ? undefined : (roleAssigner as never);

  const registrationConfig = new RegistrationConfig(config as never);
  const secrets = new ConfirmationSecretsService(registrationConfig);
  const delivery = new ConfirmationDeliveryService(
    mailer as never,
    registrationConfig,
    audit as unknown as RegistrationAuditService,
  );
  const service = new RegistrationService(
    users as never,
    attempts as never,
    hasher as never,
    secrets,
    delivery,
    registrationConfig,
    audit as unknown as RegistrationAuditService,
    roleAssignerArg,
  );
  const confirmation = new ConfirmationService(
    users as never,
    attempts as never,
    secrets,
    delivery,
    audit as unknown as RegistrationAuditService,
    roleAssignerArg,
  );

  return {
    service,
    confirmation,
    users,
    attempts,
    hasher,
    mailer,
    audit,
    roleAssigner,
    secrets,
    delivery,
    config,
    configValues,
  };
}

/** The n-th mail handed to the MailService mock. */
export function sentMail(
  f: { mailer: { send: jest.Mock } },
  call = 0,
): SentMail {
  return callArg<SentMail>(f.mailer.send, 0, call);
}

/** Typed access to an argument of a recorded mock call (jest types `calls` as any[][]). */
export function callArg<T>(mock: jest.Mock, argIndex: number, call = 0): T {
  return (mock.mock.calls[call] as unknown[])[argIndex] as T;
}
