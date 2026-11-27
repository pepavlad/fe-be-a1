import { Repository } from 'typeorm';

import { isUniqueViolation } from '@/modules/users/users.errors';

import { NameTakenError } from './rbac.errors';

/** Saves the entity, mapping a unique violation (23505) to `NameTakenError`. */
export async function saveOrNameTaken<T extends object>(
  repo: Repository<T>,
  entity: T,
): Promise<T> {
  try {
    return await repo.save(entity);
  } catch (err) {
    if (isUniqueViolation(err)) throw new NameTakenError();
    throw err;
  }
}
