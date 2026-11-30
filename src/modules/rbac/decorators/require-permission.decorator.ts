import { CustomDecorator, SetMetadata } from '@nestjs/common';

import { NAME_PATTERN } from '../rbac.constants';
import { RequiredPermission } from '../rbac.types';

const PARAM_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

export const PERMISSION_KEY = 'rbac:permission';

/**
 * The permission and action a route needs, on a handler or a controller (the
 * handler's wins). Both are trimmed and lowercased; an invalid name throws when
 * the decorator is applied, so a typo fails at startup, not on a request.
 *
 * `options.foreign` adds a second action (normalised like `action`) that
 * `AccessGuard` also requires when the route param `foreign.param` differs from
 * the caller's own user id. The param name is kept as is.
 */
export function RequirePermission(
  permission: string,
  action: string,
  options?: { foreign?: { param: string; action: string } },
): CustomDecorator {
  const required: RequiredPermission = {
    permission: normalise(permission, 'permission'),
    action: normalise(action, 'action'),
  };
  const foreign = options?.foreign;
  if (foreign !== undefined) {
    if (!PARAM_PATTERN.test(foreign.param)) {
      throw new Error(
        `RequirePermission: invalid foreign param name "${foreign.param}"`,
      );
    }
    required.foreign = {
      param: foreign.param,
      action: normalise(foreign.action, 'action'),
    };
  }
  return SetMetadata(PERMISSION_KEY, required);
}

function normalise(value: string, what: 'permission' | 'action'): string {
  const name = value.trim().toLowerCase();
  if (!NAME_PATTERN.test(name)) {
    throw new Error(`RequirePermission: invalid ${what} name "${value}"`);
  }
  return name;
}
