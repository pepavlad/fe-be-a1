import { Logger } from '@nestjs/common';

import { RbacAuditService } from '@/modules/rbac/rbac-audit.service';

const LEAKS = {
  cookie: 'access_token=eyJhbGciOi.secret',
  description: 'private description text',
};

describe('RbacAuditService', () => {
  let audit: RbacAuditService;
  let log: jest.SpyInstance;
  let warn: jest.SpyInstance;
  let error: jest.SpyInstance;

  const parsed = (spy: jest.SpyInstance): Record<string, unknown>[] =>
    spy.mock.calls.map(
      (c: unknown[]) => JSON.parse(String(c[0])) as Record<string, unknown>,
    );

  beforeEach(() => {
    log = jest.spyOn(Logger.prototype, 'log').mockImplementation();
    warn = jest.spyOn(Logger.prototype, 'warn').mockImplementation();
    error = jest.spyOn(Logger.prototype, 'error').mockImplementation();
    audit = new RbacAuditService();
  });

  afterEach(() => jest.restoreAllMocks());

  it('copies only whitelisted fields', () => {
    audit.adminChange({
      actorUserId: 'u1',
      operation: 'role.create',
      entityType: 'role',
      entityId: 'r1',
      policyVersion: 7,
      ...LEAKS,
    } as never);
    audit.adminRejected({
      actorUserId: 'u1',
      operation: 'RolesController.create',
      status: 409,
      ...LEAKS,
    } as never);
    audit.accessDenied({
      actorUserId: 'u2',
      permission: 'users',
      action: 'list',
      operation: 'UsersController.list',
      ...LEAKS,
    } as never);

    const lines = [log, warn, error].flatMap((spy) =>
      (spy.mock.calls as unknown[][]).map((c) => String(c[0])),
    );
    expect(lines).toHaveLength(3);
    for (const line of lines) {
      expect(line).not.toContain('cookie');
      expect(line).not.toContain('description');
      expect(line).not.toContain(LEAKS.cookie);
      expect(line).not.toContain(LEAKS.description);
    }
    expect(parsed(log)).toEqual([
      {
        event: 'rbac.admin_change',
        outcome: 'success',
        actorUserId: 'u1',
        operation: 'role.create',
        entityType: 'role',
        entityId: 'r1',
        policyVersion: 7,
      },
    ]);
    expect(parsed(warn)).toEqual([
      {
        event: 'rbac.admin_rejected',
        outcome: 'failure',
        actorUserId: 'u1',
        operation: 'RolesController.create',
        status: 409,
      },
      {
        event: 'rbac.access_denied',
        outcome: 'failure',
        actorUserId: 'u2',
        permission: 'users',
        action: 'list',
        operation: 'UsersController.list',
      },
    ]);
  });

  it('logs policy lifecycle events at their levels', () => {
    audit.policyReloaded(3);
    audit.policyVersionChanged(4, 'default_role');
    audit.policyReloadFailed('connection refused');

    expect(parsed(log)).toEqual([
      { event: 'rbac.policy_reloaded', outcome: 'success', policyVersion: 3 },
      {
        event: 'rbac.policy_version_changed',
        outcome: 'success',
        policyVersion: 4,
        source: 'default_role',
      },
    ]);
    expect(parsed(error)).toEqual([
      {
        event: 'rbac.policy_reload_failed',
        outcome: 'failure',
        reason: 'connection refused',
      },
    ]);
    expect(warn).not.toHaveBeenCalled();
  });

  it('warns on a failed access-context read with name and code only', () => {
    audit.accessContextFailed({
      errorName: 'QueryFailedError',
      code: '57P01',
      ...LEAKS,
    } as never);
    audit.accessContextFailed({ errorName: 'Error' });

    expect(parsed(warn)).toEqual([
      {
        event: 'rbac.access_context_failed',
        outcome: 'failure',
        errorName: 'QueryFailedError',
        code: '57P01',
      },
      {
        event: 'rbac.access_context_failed',
        outcome: 'failure',
        errorName: 'Error',
      },
    ]);
  });

  it('omits an absent actor on a rejected admin operation', () => {
    audit.adminRejected({ operation: 'RolesController.list', status: 403 });

    expect(parsed(warn)).toEqual([
      {
        event: 'rbac.admin_rejected',
        outcome: 'failure',
        operation: 'RolesController.list',
        status: 403,
      },
    ]);
  });

  it('warns on a missing default role with the user id only', () => {
    audit.defaultRoleMissing('u1');

    expect(parsed(warn)).toEqual([
      {
        event: 'rbac.default_role_missing',
        outcome: 'failure',
        userId: 'u1',
        role: 'user',
      },
    ]);
  });
});
