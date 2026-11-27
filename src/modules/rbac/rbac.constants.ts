/** Role and permission names: lowercase, start with a letter, max 64 chars. */
export const NAME_PATTERN = /^[a-z][a-z0-9._-]{0,63}$/;
export const DESCRIPTION_MAX = 500;
export const ACTIONS_MAX = 64;
export const ROLE_IDS_MAX = 64;

export const ADMIN_ROLE = 'admin';
export const USER_ROLE = 'user';

export const RBAC_PERMISSION = 'rbac';
export const MANAGE_ACTION = 'manage';

export const USERS_PERMISSION = 'users';
export const USERS_ACTIONS = [
  'read',
  'read_any',
  'update',
  'update_any',
  'delete',
  'delete_any',
  'list',
] as const;
/** Actions the default `user` role is granted on `users`: own record only. */
export const USER_ROLE_ACTIONS = ['read', 'update', 'delete'] as const;

/** The single `rbac_policy_state` row. */
export const POLICY_STATE_ID = 1;

/** Version reads per `authorize` call before giving up with 503. */
export const AUTHORIZE_MAX_ATTEMPTS = 3;
