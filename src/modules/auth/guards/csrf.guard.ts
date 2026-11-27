import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import type { FastifyRequest } from 'fastify';

import { AuthConfig } from '../auth.config';
import { CSRF_HEADER } from '../auth.constants';
import { CsrfRejectedError } from '../auth.errors';

/** Methods that must not change state, so they are not checked. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Origin check for every non-safe method (anything but GET, HEAD, OPTIONS).
 * Exported by AuthModule for the global `AccessGuard` (RbacModule), which runs it
 * on every protected route: other modules mark routes with `@RequirePermission`
 * (or `@Public()`) and do not add this guard themselves. No Origin (non-browser
 * client) is allowed. Otherwise
 * the Origin must be this server's own origin, or the configured frontend
 * origin together with the custom header (which forces a CORS preflight).
 * Comparison is exact string equality.
 */
@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(private readonly config: AuthConfig) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<FastifyRequest>();
    if (SAFE_METHODS.has(req.method)) return true;

    const origin = req.headers.origin;
    if (origin === undefined) return true;
    if (origin === `${req.protocol}://${req.host}`) return true;

    const trusted = this.config.frontendOrigin;
    if (
      trusted !== null &&
      origin === trusted &&
      req.headers[CSRF_HEADER] === '1'
    ) {
      return true;
    }
    throw new CsrfRejectedError();
  }
}
