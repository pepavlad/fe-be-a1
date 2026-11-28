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

    const lines = [log, warn, error].flatMap((spy) =>
      (spy.mock.calls as unknown[][]).map((c) => String(c[0])),
    );
    expect(lines).toHaveLength(2);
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
    ]);
  });

  it('logs policy lifecycle events at their levels', () => {
    audit.policyReloaded(3);
    audit.policyVersionChanged(4, 'default_role');
    audit.policyReloadFailed('QueryFailedError');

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
        errorName: 'QueryFailedError',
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

  describe('access decisions', () => {
    const lines = () =>
      [log, warn, error].flatMap((spy) =>
        (spy.mock.calls as unknown[][]).map((c) => String(c[0])),
      );
    const noLeaks = () => {
      for (const line of lines()) {
        expect(line).not.toContain('cookie');
        expect(line).not.toContain(LEAKS.cookie);
        expect(line).not.toContain(LEAKS.description);
      }
    };

    it('sessionRejected warns with requestId, operation and category only', () => {
      audit.sessionRejected({
        requestId: 'req-1',
        operation: 'DocsController.read',
        category: 'expired',
        ...LEAKS,
      } as never);

      expect(parsed(warn)).toEqual([
        {
          event: 'access.session_rejected',
          outcome: 'failure',
          requestId: 'req-1',
          operation: 'DocsController.read',
          category: 'expired',
        },
      ]);
      expect(log).not.toHaveBeenCalled();
      expect(error).not.toHaveBeenCalled();
      noLeaks();
    });

    it('accessDenied warns with the decision fields only', () => {
      audit.accessDenied({
        requestId: 'req-2',
        operation: 'DocsController.write',
        actorUserId: 'u1',
        category: 'permission_denied',
        permission: 'docs',
        action: 'write',
        policyVersion: 7,
        ...LEAKS,
      } as never);
      audit.accessDenied({
        requestId: 'req-3',
        operation: 'DocsController.write',
        actorUserId: 'u1',
        category: 'csrf_rejected',
      });

      expect(parsed(warn)).toEqual([
        {
          event: 'access.denied',
          outcome: 'failure',
          requestId: 'req-2',
          operation: 'DocsController.write',
          actorUserId: 'u1',
          category: 'permission_denied',
          permission: 'docs',
          action: 'write',
          policyVersion: 7,
        },
        {
          event: 'access.denied',
          outcome: 'failure',
          requestId: 'req-3',
          operation: 'DocsController.write',
          actorUserId: 'u1',
          category: 'csrf_rejected',
        },
      ]);
      noLeaks();
    });

    it('accessGranted logs with the decision fields only', () => {
      audit.accessGranted({
        requestId: 'req-4',
        operation: 'DocsController.write',
        actorUserId: 'u1',
        permission: 'docs',
        action: 'write',
        policyVersion: 7,
        ...LEAKS,
      } as never);

      expect(parsed(log)).toEqual([
        {
          event: 'access.granted',
          outcome: 'success',
          requestId: 'req-4',
          operation: 'DocsController.write',
          actorUserId: 'u1',
          permission: 'docs',
          action: 'write',
          policyVersion: 7,
        },
      ]);
      expect(warn).not.toHaveBeenCalled();
      noLeaks();
    });

    it('authorizationUnavailable errors with requestId, operation and dependency only', () => {
      audit.authorizationUnavailable({
        requestId: 'req-5',
        operation: 'DocsController.read',
        dependency: 'rbac_snapshot',
        ...LEAKS,
      } as never);

      expect(parsed(error)).toEqual([
        {
          event: 'access.unavailable',
          outcome: 'failure',
          requestId: 'req-5',
          operation: 'DocsController.read',
          dependency: 'rbac_snapshot',
        },
      ]);
      noLeaks();
    });
  });
});
