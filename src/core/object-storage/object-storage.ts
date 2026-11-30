import { Readable } from 'stream';

export const OBJECT_STORAGE = Symbol('OBJECT_STORAGE');

export type ObjectReadResult =
  | { kind: 'found'; body: Readable }
  | { kind: 'not_found' }
  | { kind: 'unavailable'; errorName: string };

export type ObjectDeleteResult =
  | { kind: 'found' }
  | { kind: 'not_found' }
  | { kind: 'unavailable'; errorName: string };

/**
 * Generic object store. Implementations never throw: every failure is mapped
 * to `not_found` or `unavailable` (with the error class name only, no message).
 */
export interface ObjectStorage {
  read(key: string): Promise<ObjectReadResult>;
  delete(key: string): Promise<ObjectDeleteResult>;
}
