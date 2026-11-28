import { Logger } from '@nestjs/common';

import { OwnershipDeniedError } from '@/core/access/access.errors';
import { assertOwner } from '@/core/access/ownership';

describe('assertOwner', () => {
  let warn: jest.SpyInstance<void, Parameters<Logger['warn']>>;
  const base = {
    requestId: 'req-1',
    actorUserId: 'u1',
    operation: 'doc.delete',
    resourceId: 'r1',
  };

  beforeEach(() => {
    warn = jest.spyOn(Logger.prototype, 'warn').mockImplementation();
  });
  afterEach(() => jest.restoreAllMocks());

  it('returns silently for the owner', () => {
    expect(() => assertOwner({ ...base, ownerId: 'u1' })).not.toThrow();
    expect(warn).not.toHaveBeenCalled();
  });

  it('denies an empty actor id even when the owner id is empty too', () => {
    expect(() =>
      assertOwner({ ...base, actorUserId: '', ownerId: '' }),
    ).toThrow(OwnershipDeniedError);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it.each(['u2', null])(
    'denies owner %p and logs exactly 7 keys',
    (ownerId) => {
      expect(() => assertOwner({ ...base, ownerId })).toThrow(
        OwnershipDeniedError,
      );
      expect(warn).toHaveBeenCalledTimes(1);
      expect(JSON.parse(String(warn.mock.calls[0]?.[0])) as unknown).toEqual({
        event: 'access.denied',
        outcome: 'failure',
        category: 'ownership_denied',
        requestId: 'req-1',
        actorUserId: 'u1',
        operation: 'doc.delete',
        resourceId: 'r1',
      });
    },
  );
});
