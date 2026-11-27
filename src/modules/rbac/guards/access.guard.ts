import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Logger,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { FastifyRequest } from 'fastify';

import { IS_PUBLIC_KEY } from '@/core/access/public.decorator';
import { AccessTokenGuard } from '@/modules/auth/guards/access-token.guard';
import { CsrfGuard } from '@/modules/auth/guards/csrf.guard';

import { PERMISSION_KEY } from '../decorators/require-permission.decorator';
import { PolicyService } from '../policy.service';
import { RbacAuditService } from '../rbac-audit.service';
import { AccessDeniedError, PolicyUnavailableError } from '../rbac.errors';
import { RequiredPermission } from '../rbac.types';

/**
 * Global guard (APP_GUARD): every route is denied unless it is `@Public()` or
 * names a `@RequirePermission` the caller's roles grant. Order: CSRF, access
 * token (their 401/403/503 pass through), then RBAC. Runs before route guards
 * and pipes, so an unauthorised caller never learns whether a resource exists.
 * Fails closed: missing metadata or user id is 403, any other error is 503.
 */
@Injectable()
export class AccessGuard implements CanActivate {
  private readonly logger = new Logger(AccessGuard.name);

  constructor(
    private readonly reflector: Reflector,
    private readonly csrf: CsrfGuard,
    private readonly accessToken: AccessTokenGuard,
    private readonly policy: PolicyService,
    private readonly audit: RbacAuditService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) {
      return true;
    }

    const request = context.switchToHttp().getRequest<FastifyRequest>();
    const operation = `${context.getClass().name}.${context.getHandler().name}`;
    request.rbacOperation = operation;

    this.csrf.canActivate(context);
    await this.accessToken.canActivate(context);

    const required = this.reflector.getAllAndOverride<
      RequiredPermission | undefined
    >(PERMISSION_KEY, targets);
    if (required === undefined) {
      this.logger.error(
        JSON.stringify({ event: 'rbac.permission_missing', operation }),
      );
      throw new AccessDeniedError();
    }

    const userId = request.userId;
    if (userId === undefined) {
      this.logger.error(
        JSON.stringify({ event: 'rbac.user_missing', operation }),
      );
      throw new AccessDeniedError();
    }

    try {
      await this.policy.authorize(userId, required.permission, required.action);
    } catch (err) {
      if (err instanceof AccessDeniedError) {
        this.audit.accessDenied({
          actorUserId: userId,
          permission: required.permission,
          action: required.action,
          operation,
        });
        throw err;
      }
      if (err instanceof PolicyUnavailableError) throw err;
      this.logger.error(
        JSON.stringify({
          event: 'rbac.authorize_failed',
          operation,
          errorName: err instanceof Error ? err.name : 'unknown',
        }),
      );
      throw new PolicyUnavailableError();
    }
    return true;
  }
}
