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

export interface CreateUserInput {
  /** Already normalized (trimmed, lowercased) by the caller. */
  email: string;
  passwordHash: string;
  status: UserStatus;
  activatedAt: Date | null;
}
