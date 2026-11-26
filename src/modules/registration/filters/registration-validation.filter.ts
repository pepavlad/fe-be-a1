import {
  ArgumentsHost,
  BadRequestException,
  Catch,
  ExceptionFilter,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';

import { RegistrationAuditService } from '../registration-audit.service';

/**
 * Request-body validation fails in the ValidationPipe, before the service runs,
 * so the service cannot audit it. This keeps "failed registration attempts"
 * complete. The body is deliberately not logged.
 */
@Catch(BadRequestException)
export class RegistrationValidationFilter implements ExceptionFilter<BadRequestException> {
  constructor(private readonly audit: RegistrationAuditService) {}

  catch(exception: BadRequestException, host: ArgumentsHost): void {
    this.audit.registrationAttempt('failure', { reason: 'VALIDATION' });

    const reply = host.switchToHttp().getResponse<FastifyReply>();
    void reply.status(exception.getStatus()).send(exception.getResponse());
  }
}
