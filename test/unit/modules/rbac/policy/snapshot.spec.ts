import {
  buildSnapshot,
  isAllowed,
  PolicyIntegrityError,
} from '@/modules/rbac/policy/snapshot';
import { PolicyRows } from '@/modules/rbac/rbac.types';

const base = (over: Partial<PolicyRows> = {}): PolicyRows => ({
  version: 1,
  roleIds: ['r1', 'r2'],
  permissions: [{ id: 'p1', name: 'docs' }],
  permissionActions: [
    { permissionId: 'p1', name: 'read' },
    { permissionId: 'p1', name: 'write' },
  ],
  grants: [{ id: 'g1', roleId: 'r2', permissionId: 'p1', allActions: false }],
  grantActions: [{ grantId: 'g1', action: 'read' }],
  ...over,
});

describe('policy snapshot', () => {
  it('allows when one of several roles grants the action', () => {
    const s = buildSnapshot(base());
    expect(isAllowed(s, ['r1', 'r2'], 'docs', 'read')).toBe(true);
  });

  it('denies when no role grants it', () => {
    expect(isAllowed(buildSnapshot(base()), ['r1'], 'docs', 'read')).toBe(
      false,
    );
  });

  it('denies with no roles', () => {
    expect(isAllowed(buildSnapshot(base()), [], 'docs', 'read')).toBe(false);
  });

  it('empty policy denies everything', () => {
    const s = buildSnapshot({
      version: 0,
      roleIds: [],
      permissions: [],
      permissionActions: [],
      grants: [],
      grantActions: [],
    });
    expect(isAllowed(s, ['r1'], 'docs', 'read')).toBe(false);
  });

  it('all-actions grant covers every current action', () => {
    const s = buildSnapshot(
      base({
        grants: [
          { id: 'g1', roleId: 'r1', permissionId: 'p1', allActions: true },
        ],
        grantActions: [],
      }),
    );
    expect(isAllowed(s, ['r1'], 'docs', 'write')).toBe(true);
    expect(isAllowed(s, ['r1'], 'docs', 'delete')).toBe(false);
  });

  it('explicit grant covers only its actions', () => {
    const s = buildSnapshot(base());
    expect(isAllowed(s, ['r2'], 'docs', 'write')).toBe(false);
  });

  it('unknown permission is denied', () => {
    expect(isAllowed(buildSnapshot(base()), ['r2'], 'nope', 'read')).toBe(
      false,
    );
  });

  it('a user role missing from the snapshot grants nothing', () => {
    expect(isAllowed(buildSnapshot(base()), ['r9'], 'docs', 'read')).toBe(
      false,
    );
  });

  describe('rejects broken links', () => {
    const cases: [string, Partial<PolicyRows>][] = [
      [
        'grant to unknown role',
        {
          grants: [
            { id: 'g1', roleId: 'rX', permissionId: 'p1', allActions: false },
          ],
        },
      ],
      [
        'grant to unknown permission',
        {
          grants: [
            { id: 'g1', roleId: 'r1', permissionId: 'pX', allActions: false },
          ],
        },
      ],
      [
        'action row for unknown grant',
        {
          grantActions: [{ grantId: 'gX', action: 'read' }],
        },
      ],
      [
        'explicit action not in permission',
        {
          grantActions: [{ grantId: 'g1', action: 'delete' }],
        },
      ],
      [
        'all-actions grant with action rows',
        {
          grants: [
            { id: 'g1', roleId: 'r1', permissionId: 'p1', allActions: true },
          ],
        },
      ],
      ['explicit grant with no action rows', { grantActions: [] }],
    ];
    it.each(cases)('%s', (_n, over) => {
      expect(() => buildSnapshot(base(over))).toThrow(PolicyIntegrityError);
    });
  });
});
