export const BCRYPT_COST = 12;
export const BCRYPT_MAX_INPUT_BYTES = 72;
export const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Per-actor read limits for GET /users/:userId and /photo (one bucket per scope). */
export const PROFILE_READ_TTL_MS = 60_000;
export const PROFILE_READ_SELF_LIMIT = 120;
export const PROFILE_READ_FOREIGN_LIMIT = 60;
