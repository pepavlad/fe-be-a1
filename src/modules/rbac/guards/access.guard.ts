import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { FastifyRequest } from 'fastify';

import { AuthorizationUnavailableError } from '@/core/access/access.errors';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@/modules/auth/auth.errors';
import { AccessTokenGuard } from '@/modules/auth/guards/access-token.guard';
import { CsrfGuard } from '@/modules/auth/guards/csrf.guard';

import { PolicyService } from '../policy.service';
import { RbacAuditService } from '../rbac-audit.service';
import { PermissionDeniedError } from '../rbac.errors';
import { PolicyDecision } from '../rbac.types';
import { resolveDeclaration } from './route-declaration';

/** No `access.granted` line for these; every other method is logged. */
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Global guard (APP_GUARD). Runs before route guards and pipes, so an
 * unauthorised caller never learns whether a resource exists. The order is
 * fixed and fails closed:
 *
 * 1. Declaration (`resolveDeclaration`). Missing or conflicting: 503
 *    `authorization_unavailable` (`route_configuration`), no check runs.
 *    `@Public()`: allowed, nothing else runs.
 * 2. Receipt: a route with `@AcceptReceipt(header)` whose header is non-empty
 *    after trimming is allowed without a session; the handler verifies the
 *    receipt and `request.userId` stays unset.
 * 3. Access token: 401 `invalid_session` (`access.session_rejected`), or 503
 *    `users` when the user lookup fails or yields no user id.
 * 4. CSRF, only for a valid session: 403 `csrf_rejected`.
 * 5. RBAC: no permission pair (receipt-only route) or a denial is 403
 *    `permission_denied`; an unavailable policy is 503 (`rbac_version` /
 *    `rbac_snapshot`, also for any unexpected error). With `foreign`
 *    declared and the route param not equal to the caller's id, a second
 *    decision for the foreign action follows the base one.
 *
 * Every rejection is audited with the request id and operation; an allowed
 * non-safe request logs `access.granted` with the policy version.
 * `request.rbacOperation` is set first, for `RbacAdminFilter`.
 */
@Injectable()
export class AccessGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly csrf: CsrfGuard,
    private readonly accessToken: AccessTokenGuard,
    private readonly policy: PolicyService,
    private readonly audit: RbacAuditService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const handler = context.getHandler();
    const cls = context.getClass();
    const operation = `${cls.name}.${handler.name}`;
    const request = context.switchToHttp().getRequest<FastifyRequest>();
    request.rbacOperation = operation;
    const requestId = request.id;

    const decl = resolveDeclaration(this.reflector, handler, cls);
    if (decl.kind === 'invalid') {
      throw this.unavailable(
        requestId,
        operation,
        new AuthorizationUnavailableError('route_configuration'),
      );
    }
    if (decl.kind === 'public') return true;

    if (decl.receiptHeader !== null) {
      const value = request.headers[decl.receiptHeader];
      if (typeof value === 'string' && value.trim() !== '') return true;
    }

    try {
      if (!(await this.accessToken.canActivate(context))) {
        throw new InvalidSessionError('missing');
      }
    } catch (err) {
      if (err instanceof InvalidSessionError) {
        this.audit.sessionRejected({
          requestId,
          operation,
          category: err.reason,
        });
      } else if (err instanceof AuthorizationUnavailableError) {
        this.unavailable(requestId, operation, err);
      }
      throw err;
    }
    const userId = request.userId;
    if (userId === undefined) {
      throw this.unavailable(
        requestId,
        operation,
        new AuthorizationUnavailableError('users'),
      );
    }

    try {
      if (!this.csrf.canActivate(context)) throw new CsrfRejectedError();
    } catch (err) {
      if (err instanceof CsrfRejectedError) {
        this.audit.accessDenied({
          requestId,
          operation,
          actorUserId: userId,
          category: 'csrf_rejected',
        });
      }
      throw err;
    }

    const required = decl.required;
    if (required === null) {
      this.audit.accessDenied({
        requestId,
        operation,
        actorUserId: userId,
        category: 'permission_denied',
      });
      throw new PermissionDeniedError();
    }

    let action = required.action;
    let policyVersion = await this.decideOrThrow(
      requestId,
      operation,
      userId,
      required.permission,
      action,
    );
    if (required.foreign !== undefined) {
      const params = request.params as Record<string, unknown> | undefined;
      if (params?.[required.foreign.param] !== userId) {
        action = required.foreign.action;
        policyVersion = await this.decideOrThrow(
          requestId,
          operation,
          userId,
          required.permission,
          action,
        );
      }
    }

    if (!SAFE_METHODS.has(request.method.toUpperCase())) {
      this.audit.accessGranted({
        requestId,
        operation,
        actorUserId: userId,
        permission: required.permission,
        action,
        policyVersion,
      });
    }
    return true;
  }

  /**
   * One policy decision: returns its policy version when allowed, throws 403
   * (audited with this action) when denied, 503 when the policy is unavailable.
   */
  private async decideOrThrow(
    requestId: string,
    operation: string,
    userId: string,
    permission: string,
    action: string,
  ): Promise<number> {
    let decision: PolicyDecision;
    try {
      decision = await this.policy.decide(userId, permission, action);
    } catch (err) {
      throw this.unavailable(
        requestId,
        operation,
        err instanceof AuthorizationUnavailableError
          ? err
          : new AuthorizationUnavailableError('rbac_snapshot'),
      );
    }
    if (!decision.allowed) {
      this.audit.accessDenied({
        requestId,
        operation,
        actorUserId: userId,
        category: 'permission_denied',
        permission,
        action,
        policyVersion: decision.policyVersion,
      });
      throw new PermissionDeniedError();
    }
    return decision.policyVersion;
  }

  /** Audits the 503 and hands the error back for the caller to throw. */
  private unavailable(
    requestId: string,
    operation: string,
    err: AuthorizationUnavailableError,
  ): AuthorizationUnavailableError {
    this.audit.authorizationUnavailable({
      requestId,
      operation,
      dependency: err.dependency,
    });
    return err;
  }
}
