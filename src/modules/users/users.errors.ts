/** A user with this email already exists, in any status. */
export class UserEmailTakenError extends Error {
  constructor() {
    super('User email is already taken');
    this.name = 'UserEmailTakenError';
  }
}

/** Postgres `unique_violation`, as surfaced by TypeORM's QueryFailedError. */
export function isUniqueViolation(error: unknown): boolean {
  const driverError = (error as { driverError?: { code?: string } } | null)
    ?.driverError;

  return driverError?.code === '23505';
}
