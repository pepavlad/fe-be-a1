import { plainToInstance } from 'class-transformer';
import { validateSync } from 'class-validator';

import { UserIdParamDto } from '@/modules/users/dto/user-id-param.dto';

const errors = (userId: unknown) =>
  validateSync(plainToInstance(UserIdParamDto, { userId }));

describe('UserIdParamDto', () => {
  it.each(['a', 'A-z_09', 'a'.repeat(128)])('accepts %s', (v) => {
    expect(errors(v)).toHaveLength(0);
  });

  it.each(['', 'a'.repeat(129), 'a b', 'é', 'a.b', '%2F'])(
    'rejects %j',
    (v) => {
      expect(errors(v).length).toBeGreaterThan(0);
    },
  );
});
