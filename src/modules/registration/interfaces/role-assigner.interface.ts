/**
 * Implemented by RBAC's `UserRolesService` (wired in `registration.module.ts`).
 * Must be idempotent and must use the caller's transaction
 * (`typeorm-transactional` context).
 */
export interface RoleAssigner {
  assignUserRole(userId: string): Promise<void>;
}

export const ROLE_ASSIGNER = Symbol('ROLE_ASSIGNER');
