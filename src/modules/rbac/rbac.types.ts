export interface PolicyRows {
  version: number;
  roleIds: string[];
  permissions: { id: string; name: string }[];
  permissionActions: { permissionId: string; name: string }[];
  grants: {
    id: string;
    roleId: string;
    permissionId: string;
    allActions: boolean;
  }[];
  grantActions: { grantId: string; action: string }[];
}

export interface PolicySnapshot {
  readonly version: number;
  /** permission name -> its actions */
  readonly actionsByPermission: ReadonlyMap<string, ReadonlySet<string>>;
  /** role id -> permission name -> granted actions, or 'all' */
  readonly grantsByRole: ReadonlyMap<
    string,
    ReadonlyMap<string, ReadonlySet<string> | 'all'>
  >;
}

export interface RequiredPermission {
  permission: string;
  action: string;
}

export type AdminOperation =
  | 'role.create'
  | 'role.replace'
  | 'role.delete'
  | 'permission.create'
  | 'permission.replace'
  | 'permission.delete'
  | 'grant.create'
  | 'grant.replace'
  | 'grant.delete'
  | 'user_roles.replace'
  | 'bootstrap';

export type EntityType =
  | 'role'
  | 'permission'
  | 'grant'
  | 'user_roles'
  | 'policy';
