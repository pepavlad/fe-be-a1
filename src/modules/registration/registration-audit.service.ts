import { Injectable, Logger } from '@nestjs/common';

import { ConfirmationMethod } from './registration.constants';

export type AuditOutcome = 'success' | 'failure';

interface AttemptContext {
  email?: string;
  userId?: string;
  reason?: string;
}

interface SentContext {
  userId: string;
  method: ConfirmationMethod;
}

interface ConfirmationContext {
  attemptId?: string;
  userId?: string;
  reason?: string;
}

/**
 * Audit trail for registration. Every method copies an explicit whitelist of
 * fields out of its context, so passing a whole request/entity by mistake can
 * never leak a password, hash, code, token or body into the log.
 */
@Injectable()
export class RegistrationAuditService {
  private readonly logger = new Logger('RegistrationAudit');

  registrationAttempt(outcome: AuditOutcome, ctx: AttemptContext): void {
    this.write('registration.attempt', outcome, {
      email: ctx.email === undefined ? undefined : maskEmail(ctx.email),
      userId: ctx.userId,
      reason: ctx.reason,
    });
  }

  confirmationSent(ctx: SentContext): void {
    this.write('registration.confirmation_sent', 'success', {
      userId: ctx.userId,
      method: ctx.method,
    });
  }

  confirmationSendFailed(ctx: SentContext): void {
    this.write('registration.confirmation_send_failed', 'failure', {
      userId: ctx.userId,
      method: ctx.method,
    });
  }

  confirmation(outcome: AuditOutcome, ctx: ConfirmationContext): void {
    this.write('registration.confirmation', outcome, {
      attemptId: ctx.attemptId,
      userId: ctx.userId,
      reason: ctx.reason,
    });
  }

  private write(
    event: string,
    outcome: AuditOutcome,
    fields: Record<string, string | undefined>,
  ): void {
    const line = JSON.stringify({ event, outcome, ...fields });

    if (outcome === 'failure') {
      this.logger.warn(line);
    } else {
      this.logger.log(line);
    }
  }
}

function maskEmail(email: string): string {
  const at = email.lastIndexOf('@');

  return at < 1 ? '***' : `${email[0]}***${email.slice(at)}`;
}
