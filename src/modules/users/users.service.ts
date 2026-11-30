import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { HashingService } from './hashing.service';
import { User } from './entities/user.entity';
import { BCRYPT_MAX_INPUT_BYTES, UUID_PATTERN } from './users.constants';
import { isUniqueViolation, UserEmailTakenError } from './users.errors';
import {
  CreateUserInput,
  UserPhotoRow,
  UserProfileRow,
  UserRecord,
  UserStatus,
} from './users.types';

/**
 * The users module's public API. The `User` entity never leaves this module;
 * callers get plain records. Methods join the caller's transaction when there
 * is one (`typeorm-transactional`).
 *
 * Invariants:
 * - `email` is stored normalized (trimmed, lowercased; callers normalize) and
 *   is unique in every status, pending included.
 * - `password_hash` holds only a bcrypt hash and never leaves the module;
 *   use `verifyCredentials` for checks. Registration's validation enforces the
 *   72-byte bcrypt input limit when a password is set; `verifyCredentials`
 *   enforces it again, treating a longer password as wrong, because bcrypt
 *   would silently compare only the first 72 bytes.
 */
@Injectable()
export class UsersService {
  constructor(
    @InjectRepository(User) private readonly users: Repository<User>,
    private readonly hasher: HashingService,
  ) {}

  existsByEmail(email: string): Promise<boolean> {
    return this.users.existsBy({ email });
  }

  /** @throws UserEmailTakenError when the email is taken (also under a race). */
  async create(input: CreateUserInput): Promise<UserRecord> {
    try {
      const saved = await this.users.save(this.users.create({ ...input }));
      return toRecord(saved);
    } catch (error: unknown) {
      if (isUniqueViolation(error)) {
        throw new UserEmailTakenError();
      }
      throw error;
    }
  }

  async findByEmail(email: string): Promise<UserRecord | null> {
    const user = await this.users.findOneBy({ email });
    return user ? toRecord(user) : null;
  }

  async findById(id: string): Promise<UserRecord | null> {
    const user = await this.users.findOneBy({ id });
    return user ? toRecord(user) : null;
  }

  /** Only id and status: all the access check needs. */
  async findStatusById(
    id: string,
  ): Promise<{ id: string; status: UserStatus } | null> {
    const user = await this.users.findOne({
      where: { id },
      select: { id: true, status: true },
    });
    return user ? { id: user.id, status: user.status } : null;
  }

  /**
   * Safe-profile columns only. `null` for no row or a non-UUID id (the column
   * is `uuid`; querying with anything else would fail in Postgres).
   */
  async findProfileById(id: string): Promise<UserProfileRow | null> {
    if (!UUID_PATTERN.test(id)) {
      return null;
    }
    const user = await this.users.findOne({
      where: { id },
      select: {
        id: true,
        email: true,
        displayName: true,
        photoKey: true,
        status: true,
        createdAt: true,
        updatedAt: true,
      },
    });
    return user
      ? {
          id: user.id,
          email: user.email,
          displayName: user.displayName,
          photoKey: user.photoKey,
          status: user.status,
          createdAt: user.createdAt,
          updatedAt: user.updatedAt,
        }
      : null;
  }

  /** Only id, status and photo key. `null` for no row or a non-UUID id. */
  async findPhotoById(id: string): Promise<UserPhotoRow | null> {
    if (!UUID_PATTERN.test(id)) {
      return null;
    }
    const user = await this.users.findOne({
      where: { id },
      select: { id: true, status: true, photoKey: true },
    });
    return user
      ? { id: user.id, status: user.status, photoKey: user.photoKey }
      : null;
  }

  /**
   * Record when the password matches, in any status (the status decision
   * belongs to the caller); `null` otherwise. An unknown email or a password
   * over 72 UTF-8 bytes still costs one bcrypt compare (`verifyDummy`).
   */
  async verifyCredentials(
    email: string,
    password: string,
  ): Promise<UserRecord | null> {
    const user = await this.users.findOneBy({ email });
    if (!user || Buffer.byteLength(password, 'utf8') > BCRYPT_MAX_INPUT_BYTES) {
      return this.hasher.verifyDummy(password).then(() => null);
    }
    const ok = await this.hasher.verify(user.passwordHash, password);
    return ok ? toRecord(user) : null;
  }

  /** Takes a row lock (`FOR UPDATE`); must run inside a transaction. */
  async findByIdForUpdate(id: string): Promise<UserRecord | null> {
    const user = await this.users.findOne({
      where: { id },
      lock: { mode: 'pessimistic_write' },
    });
    return user ? toRecord(user) : null;
  }

  /** Ids of every `active` user (pending, blocked and deleted are left out). */
  async listActiveIds(): Promise<string[]> {
    const users = await this.users.find({
      select: { id: true },
      where: { status: UserStatus.Active },
    });
    return users.map((u) => u.id);
  }

  async activate(id: string, activatedAt: Date): Promise<void> {
    await this.users.update(id, { status: UserStatus.Active, activatedAt });
  }
}

function toRecord(user: User): UserRecord {
  return {
    id: user.id,
    email: user.email,
    status: user.status,
    activatedAt: user.activatedAt,
  };
}
