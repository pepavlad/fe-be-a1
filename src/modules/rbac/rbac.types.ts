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

/** Outcome of `PolicyService.decide`, with the snapshot version it was made on. */
export interface PolicyDecision {
  allowed: boolean;
  policyVersion: number;
}

export interface RequiredPermission {
  permission: string;
  action: string;
  /**
   * Extra action needed when the route param `param` is not the caller's own
   * user id (compared as raw strings; a missing param counts as foreign).
   */
  foreign?: { param: string; action: string };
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

/** The only role fields an admin response carries. */
export interface RoleView {
  id: string;
  name: string;
  description: string | null;
  createdAt: Date;
  updatedAt: Date;
}

declare module 'fastify' {
  interface FastifyRequest {
    /**
     * `Controller.handler` of the route, set by `AccessGuard` before CSRF and
     * the access token, so `RbacAdminFilter` can audit any rejection with it
     * (an exception filter's host does not know the handler).
     */
    rbacOperation?: string;
  }
}

/** The only permission fields an admin response carries. */
export interface PermissionView {
  id: string;
  name: string;
  description: string | null;
  /** Sorted. */
  actions: string[];
  createdAt: Date;
  updatedAt: Date;
}

/** The only grant fields an admin response carries. */
export interface GrantView {
  id: string;
  roleId: string;
  permissionId: string;
  /** True: every current and future action, and `actions` is `[]`. */
  allActions: boolean;
  /** Sorted; non-empty exactly when `allActions` is false. */
  actions: string[];
  createdAt: Date;
  updatedAt: Date;
}

/** A user's role assignments; never any user profile field. */
export interface UserRolesView {
  userId: string;
  /** Sorted. */
  roleIds: string[];
}
