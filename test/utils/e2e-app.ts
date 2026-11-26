/**
 * Shared bootstrap for the e2e suites: the app is built like main.ts builds it
 * (validation pipe, cookies, JSON body parser), against real Postgres.
 */
import fastifyCookie from '@fastify/cookie';
import { Logger, Type, ValidationPipe } from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { DataSource } from 'typeorm';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from '@/core/app/app.module';
import { acceptEmptyJsonBody } from '@/core/app/json-body';
import { validationPipeOptions } from '@/core/app/validation';
import { ConfigService } from '@/core/config/config.service';
import { Config } from '@/core/config/config.types';
import { MailService } from '@/modules/mail/mail.service';

export interface E2eAppOptions {
  /** Replaces MailService. */
  mailer: { send(message: { to: string; text: string }): Promise<void> };
  /** Extra modules next to AppModule (e.g. a test-only controller). */
  extraImports?: Type[];
}

export interface E2eApp {
  app: NestFastifyApplication;
  dataSource: DataSource;
  config: ConfigService;
}

export async function createE2eApp({
  mailer,
  extraImports = [],
}: E2eAppOptions): Promise<E2eApp> {
  // Same as main.ts: must run before the application (and its DataSource) is created.
  initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

  const moduleRef = await Test.createTestingModule({
    imports: [AppModule, ...extraImports],
  })
    .overrideProvider(MailService)
    .useValue(mailer)
    .compile();

  const app = moduleRef.createNestApplication<NestFastifyApplication>(
    new FastifyAdapter(),
  );
  app.useGlobalPipes(new ValidationPipe(validationPipeOptions));
  const config = app.get(ConfigService);
  await app.register(fastifyCookie, { secret: config.get('COOKIE_SECRET') });
  await app.init();
  acceptEmptyJsonBody(app.getHttpAdapter().getInstance());
  await app.getHttpAdapter().getInstance().ready();

  const dataSource = app.get(DataSource);
  await dataSource.runMigrations();

  return { app, dataSource, config };
}

/** Every table the suites write to; all e2e files share one database. */
export function truncateAll(dataSource: DataSource): Promise<unknown> {
  return dataSource.query(
    'TRUNCATE TABLE "login_attempts", "registration_attempts", "users" CASCADE',
  );
}

/**
 * Lets a test switch config at runtime. `overrides` is read on every call, so
 * a test may reassign the object it returns; unset keys fall through.
 */
export function installConfigOverrides(
  config: ConfigService,
  overrides: () => Record<string, unknown>,
): void {
  const realGet = config.get.bind(config) as (key: keyof Config) => string;

  jest.spyOn(config, 'get').mockImplementation((key) => {
    const current = overrides();
    return key in current ? (current[key] as string) : realGet(key);
  });
}

/** Silences Logger and records its messages into `lines`. */
export function captureLogs(lines: string[]): void {
  const capture = (message: unknown) => {
    lines.push(String(message));
  };
  jest.spyOn(Logger.prototype, 'log').mockImplementation(capture);
  jest.spyOn(Logger.prototype, 'warn').mockImplementation(capture);
  jest.spyOn(Logger.prototype, 'error').mockImplementation(capture);
}

/** JSON POST, as a browser fetch sends it; `payload` undefined means no body. */
export function jsonPost(app: NestFastifyApplication) {
  return (
    url: string,
    payload?: unknown,
    headers: Record<string, string> = {},
  ) =>
    app.inject({
      method: 'POST',
      url,
      headers: { 'content-type': 'application/json', ...headers },
      payload: payload === undefined ? undefined : JSON.stringify(payload),
    });
}
