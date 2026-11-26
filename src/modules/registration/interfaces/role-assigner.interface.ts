/**
 * Implemented by the RBAC module once it is connected. Must be idempotent and
 * must use the caller's transaction (`typeorm-transactional` context).
 */
export interface RoleAssigner {
  assignUserRole(userId: string): Promise<void>;
}

export const ROLE_ASSIGNER = Symbol('ROLE_ASSIGNER');
