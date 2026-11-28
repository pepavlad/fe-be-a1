import { Injectable, Logger } from '@nestjs/common';

import { USER_ROLE } from './rbac.constants';
import { AdminOperation, EntityType } from './rbac.types';

type Outcome = 'success' | 'failure';
type Fields = Record<string, string | number | undefined>;

interface AdminChangeContext {
  actorUserId: string;
  operation: AdminOperation;
  entityType: EntityType;
  entityId: string;
  policyVersion: number;
}

interface AdminRejectedContext {
  actorUserId?: string;
  /** `Controller.handler` of the rejected route. */
  operation: string;
  status: number;
}

interface AccessContextFailedContext {
  /** `Error.name`, e.g. `QueryFailedError`; never the message (it may quote input). */
  errorName: string;
  /** Postgres SQLSTATE when there is one. */
  code?: string;
}

interface AccessDeniedContext {
  actorUserId: string;
  permission: string;
  action: string;
  /** `Controller.handler` of the denied route. */
  operation: string;
}

/**
 * Audit trail for RBAC. Every method copies an explicit whitelist of fields
 * out of its context, so a whole request, entity or snapshot passed by
 * mistake never reaches the log (no tokens, cookies, descriptions, bodies).
 */
@Injectable()
export class RbacAuditService {
  private readonly logger = new Logger('RbacAudit');

  adminChange(ctx: AdminChangeContext): void {
    this.write('log', 'rbac.admin_change', 'success', {
      actorUserId: ctx.actorUserId,
      operation: ctx.operation,
      entityType: ctx.entityType,
      entityId: ctx.entityId,
      policyVersion: ctx.policyVersion,
    });
  }

  adminRejected(ctx: AdminRejectedContext): void {
    this.write('warn', 'rbac.admin_rejected', 'failure', {
      actorUserId: ctx.actorUserId,
      operation: ctx.operation,
      status: ctx.status,
    });
  }

  accessDenied(ctx: AccessDeniedContext): void {
    this.write('warn', 'rbac.access_denied', 'failure', {
      actorUserId: ctx.actorUserId,
      permission: ctx.permission,
      action: ctx.action,
      operation: ctx.operation,
    });
  }

  accessContextFailed(ctx: AccessContextFailedContext): void {
    this.write('warn', 'rbac.access_context_failed', 'failure', {
      errorName: ctx.errorName,
      code: ctx.code,
    });
  }

  policyReloaded(version: number): void {
    this.write('log', 'rbac.policy_reloaded', 'success', {
      policyVersion: version,
    });
  }

  policyReloadFailed(reason: string): void {
    this.write('error', 'rbac.policy_reload_failed', 'failure', { reason });
  }

  policyVersionChanged(version: number, source: string): void {
    this.write('log', 'rbac.policy_version_changed', 'success', {
      policyVersion: version,
      source,
    });
  }

  /** Activation found no default role to assign (e.g. the policy is not bootstrapped). */
  defaultRoleMissing(userId: string): void {
    this.write('warn', 'rbac.default_role_missing', 'failure', {
      userId,
      role: USER_ROLE,
    });
  }

  /** A route with a missing or conflicting access declaration (found at startup). */
  routeInvalid(ctx: { operation: string; reason: string }): void {
    this.write('error', 'access.route_invalid', 'failure', {
      operation: ctx.operation,
      reason: ctx.reason,
    });
  }

  private write(
    level: 'log' | 'warn' | 'error',
    event: string,
    outcome: Outcome,
    fields: Fields,
  ): void {
    this.logger[level](JSON.stringify({ event, outcome, ...fields }));
  }
}
