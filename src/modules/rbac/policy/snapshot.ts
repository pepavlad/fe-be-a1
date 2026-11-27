import { PolicyRows, PolicySnapshot } from '../rbac.types';

export class PolicyIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyIntegrityError';
  }
}

export function buildSnapshot(rows: PolicyRows): PolicySnapshot {
  const roles = new Set(rows.roleIds);
  const permNameById = new Map(rows.permissions.map((p) => [p.id, p.name]));
  const actionsByPermission = new Map<string, Set<string>>();
  for (const p of rows.permissions) actionsByPermission.set(p.name, new Set());
  for (const a of rows.permissionActions) {
    const name = permNameById.get(a.permissionId);
    if (name === undefined) {
      throw new PolicyIntegrityError(
        `permission action ${a.name} references unknown permission ${a.permissionId}`,
      );
    }
    actionsByPermission.get(name)!.add(a.name);
  }

  const grantsById = new Map(rows.grants.map((g) => [g.id, g]));
  const explicit = new Map<string, Set<string>>();
  for (const ga of rows.grantActions) {
    const grant = grantsById.get(ga.grantId);
    if (!grant) {
      throw new PolicyIntegrityError(
        `grant action references unknown grant ${ga.grantId}`,
      );
    }
    if (grant.allActions) {
      throw new PolicyIntegrityError(
        `all-actions grant ${grant.id} has action rows`,
      );
    }
    const permName = permNameById.get(grant.permissionId);
    if (!permName || !actionsByPermission.get(permName)?.has(ga.action)) {
      throw new PolicyIntegrityError(
        `action ${ga.action} of grant ${grant.id} is not an action of its permission`,
      );
    }
    let set = explicit.get(grant.id);
    if (!set) explicit.set(grant.id, (set = new Set()));
    set.add(ga.action);
  }

  const grantsByRole = new Map<
    string,
    Map<string, ReadonlySet<string> | 'all'>
  >();
  for (const g of rows.grants) {
    if (!roles.has(g.roleId)) {
      throw new PolicyIntegrityError(
        `grant ${g.id} references unknown role ${g.roleId}`,
      );
    }
    const permName = permNameById.get(g.permissionId);
    if (permName === undefined) {
      throw new PolicyIntegrityError(
        `grant ${g.id} references unknown permission ${g.permissionId}`,
      );
    }
    let value: ReadonlySet<string> | 'all';
    if (g.allActions) {
      value = 'all';
    } else {
      const set = explicit.get(g.id);
      if (!set || set.size === 0) {
        throw new PolicyIntegrityError(
          `explicit grant ${g.id} has no action rows`,
        );
      }
      value = set;
    }
    let perms = grantsByRole.get(g.roleId);
    if (!perms) {
      perms = new Map<string, ReadonlySet<string> | 'all'>();
      grantsByRole.set(g.roleId, perms);
    }
    if (perms.has(permName)) {
      throw new PolicyIntegrityError(
        `duplicate grant for role ${g.roleId} and permission ${permName}`,
      );
    }
    perms.set(permName, value);
  }

  return { version: rows.version, actionsByPermission, grantsByRole };
}

export function isAllowed(
  s: PolicySnapshot,
  roleIds: readonly string[],
  permission: string,
  action: string,
): boolean {
  const actions = s.actionsByPermission.get(permission);
  if (!actions?.has(action)) return false;
  for (const roleId of roleIds) {
    const grant = s.grantsByRole.get(roleId)?.get(permission);
    if (grant === 'all' || grant?.has(action)) return true;
  }
  return false;
}
