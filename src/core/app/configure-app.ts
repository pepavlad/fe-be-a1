import compression from '@fastify/compress';
import fastifyCookie from '@fastify/cookie';
import { ValidationPipe } from '@nestjs/common';
import type { FastifyServerOptions } from 'fastify';
import type { NestFastifyApplication } from '@nestjs/platform-fastify';

import { ConfigService } from '@/core/config/config.service';

import { acceptEmptyJsonBody } from './json-body';
import { validationPipeOptions } from './validation';

/**
 * Options for the `FastifyAdapter` constructor, which runs before the app (and
 * so ConfigService) exists. ConfigModule.forRoot() has already loaded .env into
 * process.env at import time, so `TRUST_PROXY` is read from there.
 */
export function fastifyAdapterOptions(): FastifyServerOptions {
  return {
    // Ids are 1-128 chars; the default 100 would 414 before the guards run.
    maxParamLength: 256,
    trustProxy: String(process.env.TRUST_PROXY).toLowerCase() === 'true',
  };
}

/**
 * Everything main.ts does to a created app before it listens, in this order:
 * compression, ValidationPipe, CORS (only `FRONTEND_ORIGIN`), signed cookies,
 * `app.init()`, then the empty-JSON-body parser (Nest installs its own JSON
 * parser in `init()`, so it must be replaced after). Shared by main.ts and the
 * e2e harness so tests run against the same HTTP stack.
 *
 * Config is read here once: a later override of `ConfigService.get` does not
 * change CORS or the cookie secret.
 */
export async function configureApp(
  app: NestFastifyApplication,
  configService: ConfigService,
): Promise<void> {
  await app.register(compression);

  app.useGlobalPipes(new ValidationPipe(validationPipeOptions));

  const frontendOrigin = configService.get('FRONTEND_ORIGIN');

  app.enableCors({
    origin: frontendOrigin ? [frontendOrigin] : false,
    credentials: true,
    allowedHeaders: ['Content-Type', 'X-CSRF-Protection'],
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
    optionsSuccessStatus: 204,
  });

  await app.register(fastifyCookie, {
    secret: configService.get('COOKIE_SECRET'),
  });

  await app.init();
  acceptEmptyJsonBody(app.getHttpAdapter().getInstance());
}
