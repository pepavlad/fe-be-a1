import { PolicyService } from '@/modules/rbac/policy.service';
import { PolicyStateService } from '@/modules/rbac/policy-state.service';
import { RbacAuditService } from '@/modules/rbac/rbac-audit.service';
import { RbacBootstrapService } from '@/modules/rbac/rbac-bootstrap.service';
import {
  AccessDeniedError,
  PolicyUnavailableError,
} from '@/modules/rbac/rbac.errors';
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

      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).resolves.toBeUndefined();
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

  describe('authorize', () => {
    it('allows without reloading when versions match', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockResolvedValue({
        version: 1,
        roleIds: [ROLE],
      });

      await f.service.authorize('u1', 'users', 'read');

      expect(f.state.readAccessContext).toHaveBeenCalledWith('u1');
      expect(f.state.loadRows).toHaveBeenCalledTimes(1);
    });

    it('denies an action the roles do not grant', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockResolvedValue({
        version: 1,
        roleIds: [OTHER_ROLE],
      });

      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(AccessDeniedError);
    });

    it('reloads when the database version moved', async () => {
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      f.state.loadRows.mockResolvedValueOnce(rows(2, true));

      await expect(
        f.service.authorize('u1', 'users', 'list'),
      ).resolves.toBeUndefined();
      expect(f.state.loadRows).toHaveBeenCalledTimes(2);
    });

    it('503 and keeps denying when the reload fails', async () => {
      // v1 would allow `read`; after v2 is committed the reload fails.
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      f.state.loadRows.mockRejectedValue(new Error('db down'));

      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);
      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);

      f.state.loadRows.mockReset().mockResolvedValueOnce(rows(2));
      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).resolves.toBeUndefined();
    });

    it('503 when the version read fails', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockRejectedValue(new Error('db down'));

      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);
      expect(f.state.loadRows).toHaveBeenCalledTimes(1);
    });

    it('warns with the error name and pg code only when the version read fails', async () => {
      const f = await initialised();
      const pgError = Object.assign(
        new Error('invalid input syntax for type uuid: "u-secret"'),
        { name: 'QueryFailedError', code: '22P02' },
      );
      f.state.readAccessContext.mockRejectedValue(pgError);

      await expect(
        f.service.authorize('u-secret', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);
      expect(f.audit.accessContextFailed).toHaveBeenCalledWith({
        errorName: 'QueryFailedError',
        code: '22P02',
      });
    });

    it('warns without a code for a non-pg failure', async () => {
      const f = await initialised();
      f.state.readAccessContext.mockRejectedValue('weird');

      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);
      expect(f.audit.accessContextFailed).toHaveBeenCalledWith({
        errorName: 'unknown',
        code: undefined,
      });
    });

    it('503 when the reloaded rows fail integrity', async () => {
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      const broken = rows(2);
      broken.grantActions.push({ grantId: 'missing', action: 'read' });
      f.state.loadRows.mockResolvedValueOnce(broken);

      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);
    });

    it('retries when the reloaded snapshot is newer than the read version', async () => {
      const f = await initialised(rows(1));
      // First read: v2 and a role that would be denied; second read: v3 with ROLE.
      f.state.readAccessContext
        .mockResolvedValueOnce({ version: 2, roleIds: [OTHER_ROLE] })
        .mockResolvedValueOnce({ version: 3, roleIds: [ROLE] });
      f.state.loadRows.mockResolvedValueOnce(rows(3, true));

      await expect(
        f.service.authorize('u1', 'users', 'list'),
      ).resolves.toBeUndefined();
      expect(f.state.readAccessContext).toHaveBeenCalledTimes(2);
      expect(f.state.loadRows).toHaveBeenCalledTimes(2);
    });

    it('503 after three mismatches', async () => {
      const f = await initialised(rows(1));
      let v = 1;
      f.state.readAccessContext.mockImplementation(() =>
        Promise.resolve({ version: ++v, roleIds: [ROLE] }),
      );
      // Every reload lands on a version no read ever returns.
      f.state.loadRows.mockResolvedValue(rows(100));

      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);
      expect(f.state.readAccessContext).toHaveBeenCalledTimes(3);
    });

    it('concurrent authorizations share one reload', async () => {
      const f = await initialised(rows(1));
      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      let release!: (r: PolicyRows) => void;
      f.state.loadRows.mockReturnValueOnce(
        new Promise<PolicyRows>((resolve) => (release = resolve)),
      );

      const a = f.service.authorize('u1', 'users', 'read');
      const b = f.service.authorize('u2', 'users', 'read');
      await new Promise((r) => setImmediate(r));
      release(rows(2));

      await expect(Promise.all([a, b])).resolves.toEqual([
        undefined,
        undefined,
      ]);
      expect(f.state.loadRows).toHaveBeenCalledTimes(2);
    });

    it('logs reload success and failure', async () => {
      const f = await initialised(rows(1));
      expect(f.audit.policyReloaded).toHaveBeenCalledWith(1);

      f.state.readAccessContext.mockResolvedValue({
        version: 2,
        roleIds: [ROLE],
      });
      f.state.loadRows.mockRejectedValueOnce(new Error('connection refused'));
      await expect(
        f.service.authorize('u1', 'users', 'read'),
      ).rejects.toBeInstanceOf(PolicyUnavailableError);
      expect(f.audit.policyReloadFailed).toHaveBeenCalledWith(
        'connection refused',
      );

      f.state.loadRows.mockResolvedValueOnce(rows(2));
      await f.service.authorize('u1', 'users', 'read');
      expect(f.audit.policyReloaded).toHaveBeenLastCalledWith(2);
      expect(f.audit.policyReloaded).toHaveBeenCalledTimes(2);
      expect(f.audit.policyReloadFailed).toHaveBeenCalledTimes(1);
    });
  });
});
