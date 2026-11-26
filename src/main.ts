import { NestFactory } from '@nestjs/core';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import compression from '@fastify/compress';
import fastifyCookie from '@fastify/cookie';
import { ValidationPipe } from '@nestjs/common';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from './core/app/app.module';
import { acceptEmptyJsonBody } from './core/app/json-body';
import { validationPipeOptions } from './core/app/validation';
import { ConfigService } from '@/core/config/config.service';

async function bootstrap() {
  initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

  // ConfigModule.forRoot() has already loaded .env into process.env at import
  // time, but ConfigService is not available before the app exists.
  const trustProxy = String(process.env.TRUST_PROXY).toLowerCase() === 'true';

  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter({ trustProxy }),
  );

  await app.register(compression);

  app.useGlobalPipes(new ValidationPipe(validationPipeOptions));

  const configService = app.get(ConfigService);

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

  // Nest installs its JSON parser in init(); replace it before the server is ready.
  await app.init();
  acceptEmptyJsonBody(app.getHttpAdapter().getInstance());

  const port = configService.get('PORT');

  await app.listen(port);
}

void bootstrap();
