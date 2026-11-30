import { Reflector } from '@nestjs/core';

import {
  PERMISSION_KEY,
  RequirePermission,
} from '@/modules/rbac/decorators/require-permission.decorator';
import { RequiredPermission } from '@/modules/rbac/rbac.types';

describe('RequirePermission', () => {
  it("normalises ' Docs ' to 'docs'", () => {
    class Target {
      @RequirePermission(' Docs ', ' READ ')
      handler() {}
    }

    expect(
      new Reflector().get<RequiredPermission>(
        PERMISSION_KEY,
        Object.getOwnPropertyDescriptor(Target.prototype, 'handler')
          ?.value as () => void,
      ),
    ).toEqual({ permission: 'docs', action: 'read' });
  });

  it("throws for 'bad name!'", () => {
    expect(() => RequirePermission('bad name!', 'read')).toThrow(
      /invalid permission/,
    );
    expect(() => RequirePermission('docs', 'bad name!')).toThrow(
      /invalid action/,
    );
  });

  const metaOf = (decorate: MethodDecorator) => {
    class Target {
      handler() {}
    }
    const desc = Object.getOwnPropertyDescriptor(Target.prototype, 'handler')!;
    decorate(Target.prototype, 'handler', desc);
    return new Reflector().get<RequiredPermission>(
      PERMISSION_KEY,
      desc.value as () => void,
    );
  };

  it('stores the foreign param and normalised action', () => {
    expect(
      metaOf(
        RequirePermission('users', 'read', {
          foreign: { param: 'userId', action: ' READ_ANY ' },
        }),
      ),
    ).toEqual({
      permission: 'users',
      action: 'read',
      foreign: { param: 'userId', action: 'read_any' },
    });
  });

  it('rejects an invalid foreign action or param', () => {
    expect(() =>
      RequirePermission('users', 'read', {
        foreign: { param: 'userId', action: 'Bad Name!' },
      }),
    ).toThrow(/invalid action/);
    expect(() =>
      RequirePermission('users', 'read', {
        foreign: { param: '1x', action: 'read_any' },
      }),
    ).toThrow(/invalid foreign param/);
  });

  it('omits foreign when not given', () => {
    expect(metaOf(RequirePermission('users', 'read'))).not.toHaveProperty(
      'foreign',
    );
  });
});
