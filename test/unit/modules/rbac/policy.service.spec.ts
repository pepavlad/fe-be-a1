import { AuthorizationUnavailableError } from '@/core/access/access.errors';
import { PolicyService } from '@/modules/rbac/policy.service';
import { PolicyStateService } from '@/modules/rbac/policy-state.service';
import { RbacAuditService } from '@/modules/rbac/rbac-audit.service';
import { RbacBootstrapService } from '@/modules/rbac/rbac-bootstrap.service';
import { PolicyRows } from '@/modules/rbac/rbac.types';

const ROLE = 'role-1';
const OTHER_ROLE = 'role-2';

/** `ROLE` may `users@read`; `withList` also grants `users@list`. */
function rows(version: number, withList = false): PolicyRows {
  return {
    version,
    roleIds: [ROLE, OTHER_ROLE],
    permissions: [{ id: 'p-users', name: 'users' }],
    permissionActions: [
      { permissionId: 'p-users', name: 'read' },
      { permissionId: 'p-users', name: 'list' },
    ],
    grants: [
      { id: 'g1', roleId: ROLE, permissionId: 'p-users', allActions: false },
    ],
    grantActions: [
      { grantId: 'g1', action: 'read' },
      ...(withList ? [{ grantId: 'g1', action: 'list' }] : []),
    ],
  };
}

function setup(ready: Promise<void> = Promise.resolve()) {
  const state = {
    loadRows: jest.fn<Promise<PolicyRows>, []>(),
    readAccessContext: jest.fn<
      Promise<{ version: number; roleIds: string[] }>,
      [string]
    >(),
  };
  const audit = {
    policyReloaded: jest.fn(),
    policyReloadFailed: jest.fn(),
    accessContextFailed: jest.fn(),
  };
  const bootstrap = { ready };
  const service = new PolicyService(
    state as unknown as PolicyStateService,
    audit as unknown as RbacAuditService,
    bootstrap as unknown as RbacBootstrapService,
  );
  return { state, audit, service };
}

/** Rejects with `AuthorizationUnavailableError` for `dependency`. */
async function expectUnavailable(
  p: Promise<unknown>,
  dependency: string,
): Promise<void> {
  const err = await p.then(
    () => {
      throw new Error('expected rejection');
    },
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(AuthorizationUnavailableError);
  expect((err as AuthorizationUnavailableError).dependency).toBe(dependency);
}

async function initialised(initial: PolicyRows = rows(1)) {
  const f = setup();
  f.state.loadRows.mockResolvedValueOnce(initial);
  await f.service.onModuleInit();
  return f;
}

describe('PolicyService', () => {
  describe('onModuleInit', () => {
    it('loads the snapshot', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockResolvedValue({
        version: 1,
        roleIds: [ROLE],
      });

      await expect(f.service.decide('u1', 'users', 'read')).resolves.toEqual({
        allowed: true,
        policyVersion: 1,
      });
      expect(f.state.loadRows).toHaveBeenCalledTimes(1);
    });

    it('rethrows a load failure', async () => {
      const f = setup();
      const boom = new Error('db down');
      f.state.loadRows.mockRejectedValueOnce(boom);

      await expect(f.service.onModuleInit()).rejects.toBe(boom);
    });

    it('waits for the bootstrap before the first load', async () => {
      let finish!: () => void;
      const f = setup(new Promise<void>((resolve) => (finish = resolve)));
      f.state.loadRows.mockResolvedValueOnce(rows(1));

      const init = f.service.onModuleInit();
      await new Promise((resolve) => setImmediate(resolve));
      expect(f.state.loadRows).not.toHaveBeenCalled();

      finish();
      await init;
      expect(f.state.loadRows).toHaveBeenCalledTimes(1);
    });

    it('does not load when the bootstrap failed', async () => {
      const boom = new Error('bootstrap failed');
      const f = setup(Promise.reject(boom));

      await expect(f.service.onModuleInit()).rejects.toBe(boom);
      expect(f.state.loadRows).not.toHaveBeenCalled();
    });
  });

  describe('decide', () => {
    it('allows with the snapshot version', async () => {
      const f = await initialised(rows(7));
      f.state.readAccessContext.mockResolvedValue({
        version: 7,
        roleIds: [ROLE],
      });

      await expect(f.service.decide('u1', 'users', 'read')).resolves.toEqual({
        allowed: true,
        policyVersion: 7,
      });
      expect(f.state.readAccessContext).toHaveBeenCalledWith('u1');
      expect(f.state.loadRows).toHaveBeenCalledTimes(1);
    });

    it('denies an action the roles do not grant', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockResolvedValue({
        version: 1,
        roleIds: [OTHER_ROLE],
      });

      await expect(f.service.decide('u1', 'users', 'read')).resolves.toEqual({
        allowed: false,
        policyVersion: 1,
      });
    });

    it('denies an unknown permission or action', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockResolvedValue({
        version: 1,
        roleIds: [ROLE],
      });

      await expect(f.service.decide('u1', 'nope', 'read')).resolves.toEqual({
        allowed: false,
        policyVersion: 1,
      });
      await expect(f.service.decide('u1', 'users', 'nope')).resolves.toEqual({
        allowed: false,
        policyVersion: 1,
      });
    });

    it('reloads when the database version moved', async () => {
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      f.state.loadRows.mockResolvedValueOnce(rows(2, true));

      await expect(f.service.decide('u1', 'users', 'list')).resolves.toEqual({
        allowed: true,
        policyVersion: 2,
      });
      expect(f.state.loadRows).toHaveBeenCalledTimes(2);
    });

    it('reload fails: 503 rbac_snapshot and the old snapshot is not used', async () => {
      // v1 would allow `read`; after v2 is committed the reload fails.
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      f.state.loadRows.mockRejectedValue(new Error('db down'));

      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_snapshot',
      );
      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_snapshot',
      );

      f.state.loadRows.mockReset().mockResolvedValueOnce(rows(2));
      await expect(f.service.decide('u1', 'users', 'read')).resolves.toEqual({
        allowed: true,
        policyVersion: 2,
      });
    });

    it('readAccessContext rejects: 503 rbac_version', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockRejectedValue(new Error('db down'));

      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_version',
      );
      expect(f.state.loadRows).toHaveBeenCalledTimes(1);
    });

    it('warns with the error name and pg code only when the version read fails', async () => {
      const f = await initialised();
      const pgError = Object.assign(
        new Error('invalid input syntax for type uuid: "u-secret"'),
        { name: 'QueryFailedError', code: '22P02' },
      );
      f.state.readAccessContext.mockRejectedValue(pgError);

      await expectUnavailable(
        f.service.decide('u-secret', 'users', 'read'),
        'rbac_version',
      );
      expect(f.audit.accessContextFailed).toHaveBeenCalledWith({
        errorName: 'QueryFailedError',
        code: '22P02',
      });
    });

    it('warns without a code for a non-pg failure', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockRejectedValue('weird');

      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_version',
      );
      expect(f.audit.accessContextFailed).toHaveBeenCalledWith({
        errorName: 'unknown',
        code: undefined,
      });
    });

    it('503 rbac_snapshot when the reloaded rows fail integrity', async () => {
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      const broken = rows(2);
      broken.grantActions.push({ grantId: 'missing', action: 'read' });
      f.state.loadRows.mockResolvedValueOnce(broken);

      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_snapshot',
      );
    });

    it('retries when the reloaded snapshot is newer than the read version', async () => {
      const f = await initialised(rows(1));
      // First read: v2 and a role that would be denied; second read: v3 with ROLE.
      f.state.readAccessContext
        .mockResolvedValueOnce({ version: 2, roleIds: [OTHER_ROLE] })
        .mockResolvedValueOnce({ version: 3, roleIds: [ROLE] });
      f.state.loadRows.mockResolvedValueOnce(rows(3, true));

      await expect(f.service.decide('u1', 'users', 'list')).resolves.toEqual({
        allowed: true,
        policyVersion: 3,
      });
      expect(f.state.readAccessContext).toHaveBeenCalledTimes(2);
      expect(f.state.loadRows).toHaveBeenCalledTimes(2);
    });

    it('version churn past max attempts is 503 rbac_snapshot', async () => {
      const f = await initialised(rows(1));
      let v = 1;
      f.state.readAccessContext.mockImplementation(() =>
        Promise.resolve({ version: ++v, roleIds: [ROLE] }),
      );
      // Every reload lands on a version no read ever returns.
      f.state.loadRows.mockResolvedValue(rows(100));

      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_snapshot',
      );
      expect(f.state.readAccessContext).toHaveBeenCalledTimes(3);
    });

    it('concurrent decisions share one reload', async () => {
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      let release!: (r: PolicyRows) => void;
      f.state.loadRows.mockReturnValueOnce(
        new Promise<PolicyRows>((resolve) => (release = resolve)),
      );

      const a = f.service.decide('u1', 'users', 'read');
      const b = f.service.decide('u2', 'users', 'read');
      await new Promise((r) => setImmediate(r));
      release(rows(2));

      await expect(Promise.all([a, b])).resolves.toEqual([
        { allowed: true, policyVersion: 2 },
        { allowed: true, policyVersion: 2 },
      ]);
      expect(f.state.loadRows).toHaveBeenCalledTimes(2);
    });

    it('logs reload success and failure, the failure by error name only', async () => {
      const f = await initialised(rows(1));
      expect(f.audit.policyReloaded).toHaveBeenCalledWith(1);

      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      f.state.loadRows.mockRejectedValueOnce(
        Object.assign(new Error('connection refused for u-secret'), {
          name: 'QueryFailedError',
        }),
      );
      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_snapshot',
      );
      expect(f.audit.policyReloadFailed).toHaveBeenCalledWith(
        'QueryFailedError',
      );

      f.state.loadRows.mockRejectedValueOnce('weird');
      await expectUnavailable(
        f.service.decide('u1', 'users', 'read'),
        'rbac_snapshot',
      );
      expect(f.audit.policyReloadFailed).toHaveBeenLastCalledWith('unknown');

      f.state.loadRows.mockResolvedValueOnce(rows(2));
      await f.service.decide('u1', 'users', 'read');
      expect(f.audit.policyReloaded).toHaveBeenLastCalledWith(2);
      expect(f.audit.policyReloaded).toHaveBeenCalledTimes(2);
      expect(f.audit.policyReloadFailed).toHaveBeenCalledTimes(2);
    });
  });
});
