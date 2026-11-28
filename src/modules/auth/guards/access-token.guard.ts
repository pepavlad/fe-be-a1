import {
  CanActivate,
  ExecutionContext,
  HttpException,
  Injectable,
  Logger,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';

import { AuthorizationUnavailableError } from '@/core/access/access.errors';

import { ACCESS_COOKIE } from '../auth.constants';
import { AuthService } from '../auth.service';

/** Authenticates the access cookie and sets `req.userId`. Public API of the auth module. */
@Injectable()
export class AccessTokenGuard implements CanActivate {
  private readonly logger = new Logger(AccessTokenGuard.name);

  constructor(private readonly auth: AuthService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<FastifyRequest>();
    try {
      req.userId = await this.auth.authenticateAccess(
        req.cookies?.[ACCESS_COOKIE],
      );
    } catch (error) {
      if (error instanceof HttpException) throw error;
      // Never the message: it can quote input. Name only.
      this.logger.error(
        JSON.stringify({
          event: 'auth.access_lookup_failed',
          errorName: error instanceof Error ? error.name : 'UnknownError',
        }),
      );
      // Infrastructure failure (e.g. DB down) must not look like a bad session.
      throw new AuthorizationUnavailableError('users');
    }
    return true;
  }
}
