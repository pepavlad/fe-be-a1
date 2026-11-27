import { Injectable, OnModuleInit } from '@nestjs/common';

import { AccessContext, PolicyStateService } from './policy-state.service';
import { buildSnapshot, isAllowed } from './policy/snapshot';
import { RbacAuditService } from './rbac-audit.service';
import { AUTHORIZE_MAX_ATTEMPTS } from './rbac.constants';
import { AccessDeniedError, PolicyUnavailableError } from './rbac.errors';
import { PolicySnapshot } from './rbac.types';

/**
 * Owns the in-memory policy snapshot. Every `authorize` compares the snapshot
 * version with the database; on a mismatch the snapshot is rebuilt and only a
 * fully built one replaces the old. A failed reload is 503, never a decision
 * on the stale snapshot.
 */
@Injectable()
export class PolicyService implements OnModuleInit {
  private snapshot: PolicySnapshot | null = null;
  private inflight: Promise<PolicySnapshot> | null = null;

  constructor(
    private readonly state: PolicyStateService,
    private readonly audit: RbacAuditService,
  ) {}

  /** A8: startup fails unless the policy loads. */
  async onModuleInit(): Promise<void> {
    await this.reload();
  }

  /** Resolves when allowed; throws `AccessDeniedError` or `PolicyUnavailableError`. */
  async authorize(
    userId: string,
    permission: string,
    action: string,
  ): Promise<void> {
    for (let attempt = 0; attempt < AUTHORIZE_MAX_ATTEMPTS; attempt++) {
      let ctx: AccessContext;
      try {
        ctx = await this.state.readAccessContext(userId);
      } catch {
        throw new PolicyUnavailableError();
      }

      let snapshot = this.snapshot;
      if (snapshot?.version !== ctx.version) {
        try {
          snapshot = await this.reload();
        } catch {
          throw new PolicyUnavailableError();
        }
        // Reloaded past (or behind) the version just read: read again.
        if (snapshot.version !== ctx.version) continue;
      }

      if (isAllowed(snapshot, ctx.roleIds, permission, action)) return;
      throw new AccessDeniedError();
    }
    throw new PolicyUnavailableError();
  }

  /** Single-flight: concurrent callers share one load. */
  private reload(): Promise<PolicySnapshot> {
    this.inflight ??= this.load().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async load(): Promise<PolicySnapshot> {
    try {
      const snapshot = buildSnapshot(await this.state.loadRows());
      this.snapshot = snapshot;
      this.audit.policyReloaded(snapshot.version);
      return snapshot;
    } catch (err) {
      this.audit.policyReloadFailed(
        err instanceof Error ? err.message : 'unknown error',
      );
      throw err;
    }
  }
}
