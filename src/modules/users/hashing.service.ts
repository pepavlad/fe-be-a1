import { Injectable } from '@nestjs/common';
import * as bcrypt from 'bcrypt';

import { BCRYPT_COST } from './users.constants';

/** Slow password hash. The algorithm is an invariant of the users module, which owns `password_hash`. */
@Injectable()
export class HashingService {
  hash(plain: string): Promise<string> {
    return bcrypt.hash(plain, BCRYPT_COST);
  }

  verify(hash: string, plain: string): Promise<boolean> {
    return bcrypt.compare(plain, hash);
  }
}
