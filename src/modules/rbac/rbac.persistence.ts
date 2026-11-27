import { Repository } from 'typeorm';

import { isUniqueViolation } from '@/modules/users/users.errors';

import { NameTakenError } from './rbac.errors';

/** Saves the entity, mapping a unique violation (23505) to the error `onUnique` builds. */
export async function saveOrConflict<T extends object>(
  repo: Repository<T>,
  entity: T,
  onUnique: () => Error,
): Promise<T> {
  try {
    return await repo.save(entity);
  } catch (err) {
    if (isUniqueViolation(err)) throw onUnique();
    throw err;
  }
}

/** `saveOrConflict` for the unique name of a role or permission. */
export function saveOrNameTaken<T extends object>(
  repo: Repository<T>,
  entity: T,
): Promise<T> {
  return saveOrConflict(repo, entity, () => new NameTakenError());
}
