import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  Logger,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';

import { ResendTooSoonError, ServiceUnavailableError } from '../auth.errors';

/**
 * HttpExceptions pass through unchanged. Anything else (DB down, etc.) becomes
 * a generic 503; only the error message is logged, never the stack or object.
 */
@Catch()
export class AuthErrorsFilter implements ExceptionFilter {
  private readonly logger = new Logger(AuthErrorsFilter.name);

  catch(exception: unknown, host: ArgumentsHost): void {
    const reply = host.switchToHttp().getResponse<FastifyReply>();

    if (exception instanceof HttpException) {
      if (exception instanceof ResendTooSoonError) {
        void reply.header('Retry-After', String(exception.retryAfterSeconds));
      }
      const status = exception.getStatus();
      const res = exception.getResponse();
      // Same as Nest's BaseExceptionFilter: string responses become JSON.
      void reply
        .status(status)
        .send(
          typeof res === 'object' ? res : { statusCode: status, message: res },
        );
      return;
    }

    this.logger.error(
      exception instanceof Error ? exception.message : 'Unknown error',
    );
    const unavailable = new ServiceUnavailableError();
    void reply.status(unavailable.getStatus()).send(unavailable.getResponse());
  }
}
