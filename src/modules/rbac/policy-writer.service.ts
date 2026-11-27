import { Injectable } from '@nestjs/common';
import { runInTransaction } from 'typeorm-transactional';

import { PolicyStateService } from './policy-state.service';
import { RbacAuditService } from './rbac-audit.service';
import { LastAdminError } from './rbac.errors';
import { AdminOperation, EntityType } from './rbac.types';

export interface WriteContext {
  actorUserId: string;
  operation: AdminOperation;
  entityType: EntityType;
}

export interface WriteOutcome<T> {
  result: T;
  /** Id of the changed entity, for the audit record. */
  entityId: string;
}

/**
 * The one write path for every RBAC admin operation (spec §1.3.6): in a single
 * transaction, lock the policy state row, apply the change, refuse a result
 * with no `rbac@manage` holder, then `version + 1`. Any throw rolls back the
 * data and the version together. The change is audited only after commit.
 * `change` must use repositories (they join the transaction), never
 * `dataSource.query` or a query runner of its own.
 */
@Injectable()
export class PolicyWriter {
  constructor(
    private readonly state: PolicyStateService,
    private readonly audit: RbacAuditService,
  ) {}

  /** @throws LastAdminError when the change would leave no user with `rbac@manage`. */
  async mutate<T>(
    ctx: WriteContext,
    change: () => Promise<WriteOutcome<T>>,
  ): Promise<T> {
    const committed = await runInTransaction(async () => {
      await this.state.lock();
      const outcome = await change();
      if (!(await this.state.adminExists())) throw new LastAdminError();
      const policyVersion = await this.state.bump();
      return { ...outcome, policyVersion };
    });

    this.audit.adminChange({
      actorUserId: ctx.actorUserId,
      operation: ctx.operation,
      entityType: ctx.entityType,
      entityId: committed.entityId,
      policyVersion: committed.policyVersion,
    });
    return committed.result;
  }
}
