import { PolicyWriter } from '@/modules/rbac/policy-writer.service';
import { LastAdminError } from '@/modules/rbac/rbac.errors';

const events: string[] = [];

jest.mock('typeorm-transactional', () => ({
  runInTransaction: async (fn: () => Promise<unknown>) => {
    events.push('begin');
    const result = await fn();
    events.push('commit');
    return result;
  },
}));

const CTX = {
  actorUserId: 'actor-1',
  operation: 'role.create',
  entityType: 'role',
} as const;

function setup(adminExists = true) {
  const state = {
    lock: jest.fn(() => {
      events.push('lock');
      return Promise.resolve(6);
    }),
    adminExists: jest.fn(() => {
      events.push('adminExists');
      return Promise.resolve(adminExists);
    }),
    bump: jest.fn(() => {
      events.push('bump');
      return Promise.resolve(7);
    }),
  };
  const audit = {
    adminChange: jest.fn(() => events.push('audit')),
  };
  const writer = new PolicyWriter(state as never, audit as never);
  const change = jest.fn(() => {
    events.push('change');
    return Promise.resolve({ result: { id: 'r-1' }, entityId: 'r-1' });
  });
  return { writer, state, audit, change };
}

describe('PolicyWriter', () => {
  beforeEach(() => {
    events.length = 0;
  });

  it('locks before change and bumps after', async () => {
    const { writer, change } = setup();
    await expect(writer.mutate(CTX, change)).resolves.toEqual({ id: 'r-1' });
    expect(events).toEqual([
      'begin',
      'lock',
      'change',
      'adminExists',
      'bump',
      'commit',
      'audit',
    ]);
  });

  it('throws LastAdminError and neither bumps nor audits when no admin remains', async () => {
    const { writer, state, audit, change } = setup(false);
    await expect(writer.mutate(CTX, change)).rejects.toBeInstanceOf(
      LastAdminError,
    );
    expect(state.bump).not.toHaveBeenCalled();
    expect(audit.adminChange).not.toHaveBeenCalled();
    expect(events).not.toContain('commit');
  });

  it('audits after commit with the bumped version', async () => {
    const { writer, audit, change } = setup();
    await writer.mutate(CTX, change);
    expect(audit.adminChange).toHaveBeenCalledWith({
      actorUserId: 'actor-1',
      operation: 'role.create',
      entityType: 'role',
      entityId: 'r-1',
      policyVersion: 7,
    });
    expect(events.indexOf('audit')).toBeGreaterThan(events.indexOf('commit'));
  });

  it('a failing change neither bumps nor audits', async () => {
    const { writer, state, audit } = setup();
    const boom = new Error('boom');
    await expect(writer.mutate(CTX, () => Promise.reject(boom))).rejects.toBe(
      boom,
    );
    expect(state.bump).not.toHaveBeenCalled();
    expect(audit.adminChange).not.toHaveBeenCalled();
  });
});
