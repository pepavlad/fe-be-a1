import type { Readable } from 'stream';

export enum UserStatus {
  Pending = 'pending',
  Active = 'active',
  Blocked = 'blocked',
  Deleting = 'deleting',
  Deleted = 'deleted',
}

/** What other modules get to see of a user. Never carries the password hash. */
export interface UserRecord {
  id: string;
  email: string;
  status: UserStatus;
  activatedAt: Date | null;
}

/** Narrow read for the profile endpoint. `photoKey` stays inside the backend. */
export interface UserProfileRow {
  id: string;
  email: string;
  displayName: string | null;
  photoKey: string | null;
  status: UserStatus;
  createdAt: Date;
  updatedAt: Date;
}

/** Narrow read for the photo endpoint. */
export interface UserPhotoRow {
  id: string;
  status: UserStatus;
  photoKey: string | null;
}

export interface CreateUserInput {
  /** Already normalized (trimmed, lowercased) by the caller. */
  email: string;
  passwordHash: string;
  status: UserStatus;
  activatedAt: Date | null;
}

/** The profile as the API returns it. Exactly these keys. */
export interface SafeProfile {
  id: string;
  email: string;
  displayName: string | null;
  photoUrl: string | null;
  status: UserStatus;
  createdAt: string;
  updatedAt: string;
}

export type PhotoOpenResult =
  | { kind: 'found'; body: Readable }
  | { kind: 'not_found' }
  | { kind: 'inconsistent' }
  | { kind: 'unavailable'; errorName: string };
