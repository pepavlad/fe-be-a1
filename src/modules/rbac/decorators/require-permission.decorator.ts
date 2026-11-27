import { CustomDecorator, SetMetadata } from '@nestjs/common';

import { NAME_PATTERN } from '../rbac.constants';
import { RequiredPermission } from '../rbac.types';

export const PERMISSION_KEY = 'rbac:permission';

/**
 * The permission and action a route needs, on a handler or a controller (the
 * handler's wins). Both are trimmed and lowercased; an invalid name throws when
 * the decorator is applied, so a typo fails at startup, not on a request.
 */
export function RequirePermission(
  permission: string,
  action: string,
): CustomDecorator {
  const required: RequiredPermission = {
    permission: normalise(permission, 'permission'),
    action: normalise(action, 'action'),
  };
  return SetMetadata(PERMISSION_KEY, required);
}

function normalise(value: string, what: 'permission' | 'action'): string {
  const name = value.trim().toLowerCase();
  if (!NAME_PATTERN.test(name)) {
    throw new Error(`RequirePermission: invalid ${what} name "${value}"`);
  }
  return name;
}
