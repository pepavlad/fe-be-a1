import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { HashingService } from './hashing.service';
import { User } from './entities/user.entity';
import { isUniqueViolation, UserEmailTakenError } from './users.errors';
import { CreateUserInput, UserRecord, UserStatus } from './users.types';

/**
 * The users module's public API. The `User` entity never leaves this module;
 * callers get plain records. Methods join the caller's transaction when there
 * is one (`typeorm-transactional`).
 *
 * Invariants:
 * - `email` is stored normalized (trimmed, lowercased; callers normalize) and
 *   is unique in every status, pending included.
 * - `password_hash` holds only a bcrypt hash and never leaves the module;
 *   use `verifyPassword` for checks. The 72-byte bcrypt input limit is enforced
 *   by the callers' validation, where the password policy lives.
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

  /** The hash never leaves this module: callers (e.g. a login module) only get a yes/no. */
  async verifyPassword(email: string, plain: string): Promise<boolean> {
    const user = await this.users.findOneBy({ email });
    return user ? this.hasher.verify(user.passwordHash, plain) : false;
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
