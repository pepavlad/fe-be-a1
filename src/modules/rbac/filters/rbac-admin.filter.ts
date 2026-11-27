import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import type { FastifyReply, FastifyRequest } from 'fastify';

import { RbacAuditService } from '../rbac-audit.service';
import { RbacServiceUnavailableError } from '../rbac.errors';

/** Rejections the spec (§1.5) audits; 401 is the auth module's, not RBAC's. */
const AUDITED = new Set<number>([
  HttpStatus.BAD_REQUEST,
  HttpStatus.FORBIDDEN,
  HttpStatus.NOT_FOUND,
  HttpStatus.CONFLICT,
  HttpStatus.SERVICE_UNAVAILABLE,
]);

/**
 * For the admin controllers. HttpExceptions pass through unchanged (string
 * bodies become JSON, as in `AuthErrorsFilter`); anything else becomes a
 * generic 503 and only its message is logged. Audited rejections carry the
 * actor, the operation and the status only, never the request body.
 */
@Catch()
export class RbacAdminFilter implements ExceptionFilter {
  private readonly logger = new Logger(RbacAdminFilter.name);

  constructor(private readonly audit: RbacAuditService) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const reply = http.getResponse<FastifyReply>();
    const request = http.getRequest<FastifyRequest>();

    let status: number;
    let body: unknown;
    if (exception instanceof HttpException) {
      status = exception.getStatus();
      const res = exception.getResponse();
      body =
        typeof res === 'object' ? res : { statusCode: status, message: res };
    } else {
      this.logger.error(
        exception instanceof Error ? exception.message : 'Unknown error',
      );
      const unavailable = new RbacServiceUnavailableError();
      status = unavailable.getStatus();
      body = unavailable.getResponse();
    }

    if (AUDITED.has(status)) {
      this.audit.adminRejected({
        actorUserId: request.userId,
        operation: request.rbacOperation ?? 'unknown',
        status,
      });
    }
    void reply.status(status).send(body);
  }
}
