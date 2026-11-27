import { CustomDecorator, SetMetadata } from '@nestjs/common';

export const IS_PUBLIC_KEY = 'access:public';

/**
 * Marks a route (handler or whole controller) as public: the global access
 * guard steps aside, and only the route's own guards run. Lives in core so
 * core controllers (health) can use it without depending on a module.
 */
export const Public = (): CustomDecorator => SetMetadata(IS_PUBLIC_KEY, true);
