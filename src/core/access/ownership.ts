import { Logger } from '@nestjs/common';

import { OwnershipDeniedError } from './access.errors';

export interface OwnershipCheck {
  requestId: string;
  actorUserId: string;
  operation: string;
  resourceId: string;
  ownerId: string | null;
}

const logger = new Logger('AccessAudit');

/**
 * Throws OwnershipDeniedError (after one audit warn line) unless the actor
 * owns the resource. Lives in core so any module can call it without
 * depending on rbac.
 */
export function assertOwner(check: OwnershipCheck): void {
  const actorValid =
    typeof check.actorUserId === 'string' && check.actorUserId !== '';
  if (actorValid && check.ownerId === check.actorUserId) return;
  logger.warn(
    JSON.stringify({
      event: 'access.denied',
      outcome: 'failure',
      category: 'ownership_denied',
      requestId: check.requestId,
      actorUserId: check.actorUserId,
      operation: check.operation,
      resourceId: check.resourceId,
    }),
  );
  throw new OwnershipDeniedError();
}
