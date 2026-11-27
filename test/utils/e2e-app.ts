/**
 * Shared bootstrap for the e2e suites: the app is built by the same
 * `configureApp` as main.ts (compression, validation pipe, CORS, cookies, JSON
 * body parser) with the same adapter options, against real Postgres.
 */
import { Logger, Type } from '@nestjs/common';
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
import { configureApp, fastifyAdapterOptions } from '@/core/app/configure-app';
import { ConfigService } from '@/core/config/config.service';
import { Config } from '@/core/config/config.types';
import { MailService } from '@/modules/mail/mail.service';

export interface E2eAppOptions {
  /** Replaces MailService. */
  mailer: { send(message: { to: string; text: string }): Promise<void> };
  /** Extra modules next to AppModule (e.g. a test-only controller). */
  extraImports?: Type[];
  /**
   * Config seen only while the app is configured (CORS origin, cookie secret),
   * which `configureApp` reads once. Removed again before this returns.
   */
  bootConfig?: Record<string, string>;
}

export interface E2eApp {
  app: NestFastifyApplication;
  dataSource: DataSource;
  config: ConfigService;
}

export async function createE2eApp({
  mailer,
  extraImports = [],
  bootConfig = {},
}: E2eAppOptions): Promise<E2eApp> {
  // Same as main.ts: must run before the application (and its DataSource) is created.
  initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

  const moduleRef = await Test.createTestingModule({
    imports: [AppModule, ...extraImports],
  })
    .overrideProvider(MailService)
    .useValue(mailer)
    .compile();

  // Before configureApp: from RBAC on, app.init() reads the RBAC tables.
  const dataSource = moduleRef.get(DataSource);
  await dataSource.runMigrations();

  const app = moduleRef.createNestApplication<NestFastifyApplication>(
    new FastifyAdapter(fastifyAdapterOptions()),
  );
  const config = app.get(ConfigService);
  const bootSpy = installConfigOverrides(config, () => bootConfig);
  try {
    await configureApp(app, config);
  } finally {
    bootSpy.mockRestore();
  }
  await app.getHttpAdapter().getInstance().ready();

  return { app, dataSource, config };
}

/** Every table the suites write to; all e2e files share one database. */
export function truncateAll(dataSource: DataSource): Promise<unknown> {
  return dataSource.query(
    'TRUNCATE TABLE "user_roles", "login_attempts", "registration_attempts", "users" CASCADE',
  );
}

/**
 * Lets a test switch config at runtime. `overrides` is read on every call, so
 * a test may reassign the object it returns; unset keys fall through.
 */
export function installConfigOverrides(
  config: ConfigService,
  overrides: () => Record<string, unknown>,
): jest.SpyInstance {
  const realGet = config.get.bind(config) as (key: keyof Config) => string;

  return jest.spyOn(config, 'get').mockImplementation((key) => {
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
