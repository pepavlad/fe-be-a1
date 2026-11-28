import { Injectable, OnModuleInit } from '@nestjs/common';

import { AuthorizationUnavailableError } from '@/core/access/access.errors';

import { AccessContext, PolicyStateService } from './policy-state.service';
import { buildSnapshot, isAllowed } from './policy/snapshot';
import { RbacAuditService } from './rbac-audit.service';
import { RbacBootstrapService } from './rbac-bootstrap.service';
import { AUTHORIZE_MAX_ATTEMPTS } from './rbac.constants';
import { PolicyDecision, PolicySnapshot } from './rbac.types';

/**
 * Owns the in-memory policy snapshot. Every `decide` compares the snapshot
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
    private readonly bootstrap: RbacBootstrapService,
  ) {}

  /**
   * A8: startup fails unless the policy loads. Waits for the bootstrap first,
   * so the first snapshot already holds what it created; a failed bootstrap
   * rejects here too and nothing is loaded.
   */
  async onModuleInit(): Promise<void> {
    await this.bootstrap.ready;
    await this.reload();
  }

  /**
   * Allowed or not, with the version of the snapshot that decided. Throws only
   * `AuthorizationUnavailableError`: `rbac_version` when the version/roles read
   * fails, `rbac_snapshot` when a reload fails or the versions keep moving.
   */
  async decide(
    userId: string,
    permission: string,
    action: string,
  ): Promise<PolicyDecision> {
    for (let attempt = 0; attempt < AUTHORIZE_MAX_ATTEMPTS; attempt++) {
      let ctx: AccessContext;
      try {
        ctx = await this.state.readAccessContext(userId);
      } catch (err) {
        this.audit.accessContextFailed(describeError(err));
        throw new AuthorizationUnavailableError('rbac_version');
      }

      let snapshot = this.snapshot;
      if (snapshot?.version !== ctx.version) {
        try {
          snapshot = await this.reload();
        } catch {
          throw new AuthorizationUnavailableError('rbac_snapshot');
        }
        // Reloaded past (or behind) the version just read: read again.
        if (snapshot.version !== ctx.version) continue;
      }

      return {
        allowed: isAllowed(snapshot, ctx.roleIds, permission, action),
        policyVersion: snapshot.version,
      };
    }
    throw new AuthorizationUnavailableError('rbac_snapshot');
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
      // Name only: a message (e.g. a pg error) can quote input.
      this.audit.policyReloadFailed(
        err instanceof Error ? err.name : 'unknown',
      );
      throw err;
    }
  }
}

/** Name and pg SQLSTATE only: the message may quote the input (the user id). */
function describeError(err: unknown): { errorName: string; code?: string } {
  if (!(err instanceof Error)) return { errorName: 'unknown', code: undefined };
  const code = (err as { code?: unknown }).code;
  return {
    errorName: err.name,
    code: typeof code === 'string' ? code : undefined,
  };
}
