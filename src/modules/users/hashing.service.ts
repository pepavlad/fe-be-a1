import { Injectable, OnModuleInit } from '@nestjs/common';
import * as bcrypt from 'bcrypt';
import { randomBytes } from 'node:crypto';

import { BCRYPT_COST } from './users.constants';

/** Slow password hash. The algorithm is an invariant of the users module, which owns `password_hash`. */
@Injectable()
export class HashingService implements OnModuleInit {
  private dummyHash = '';

  async onModuleInit(): Promise<void> {
    this.dummyHash = await this.hash(randomBytes(32).toString('hex'));
  }

  hash(plain: string): Promise<string> {
    return bcrypt.hash(plain, BCRYPT_COST);
  }

  verify(hash: string, plain: string): Promise<boolean> {
    return bcrypt.compare(plain, hash);
  }

  /**
   * Spends one real bcrypt compare against a random hash and always answers
   * `false`, so "no such user" costs the same time as "wrong password".
   */
  async verifyDummy(plain: string): Promise<boolean> {
    await bcrypt.compare(plain, this.dummyHash);
    return false;
  }
}
