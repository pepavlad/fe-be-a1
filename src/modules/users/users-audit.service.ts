import { Injectable, Logger } from '@nestjs/common';

type Level = 'log' | 'warn' | 'error';
type Fields = Record<string, string | number | undefined>;

export interface UsersReadContext {
  /** Fastify's `request.id`. */
  requestId: string;
  actorUserId: string;
  operation: 'profile' | 'photo';
  scope: 'self' | 'foreign';
  targetUserId: string;
  result:
    | 'success'
    | 'not_found'
    | 'rate_limited'
    | 'unavailable'
    | 'inconsistent';
  durationMs: number;
  dependency?: 'database' | 'storage';
  /** `Error.name` only; never the message. */
  errorName?: string;
}

const LEVELS: Record<UsersReadContext['result'], Level> = {
  success: 'log',
  not_found: 'warn',
  rate_limited: 'warn',
  unavailable: 'error',
  inconsistent: 'error',
};

/**
 * Audit trail for profile and photo reads. Copies an explicit whitelist, so
 * a profile, email, display name or photo key passed by mistake is not logged.
 */
@Injectable()
export class UsersAuditService {
  private readonly logger = new Logger('UsersAudit');

  read(ctx: UsersReadContext): void {
    this.write(
      LEVELS[ctx.result],
      'users.read',
      ctx.result === 'success' ? 'success' : 'failure',
      {
        requestId: ctx.requestId,
        actorUserId: ctx.actorUserId,
        operation: ctx.operation,
        scope: ctx.scope,
        targetUserId: ctx.targetUserId,
        result: ctx.result,
        durationMs: ctx.durationMs,
        dependency: ctx.dependency,
        errorName: ctx.errorName,
      },
    );
  }

  private write(
    level: Level,
    event: string,
    outcome: 'success' | 'failure',
    fields: Fields,
  ): void {
    this.logger[level](JSON.stringify({ event, outcome, ...fields }));
  }
}
