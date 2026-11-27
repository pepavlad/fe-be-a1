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
