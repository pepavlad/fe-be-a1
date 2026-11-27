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
});
