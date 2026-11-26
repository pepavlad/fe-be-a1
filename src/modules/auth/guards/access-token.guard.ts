import {
  CanActivate,
  ExecutionContext,
  HttpException,
  Injectable,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';

import { ACCESS_COOKIE } from '../auth.constants';
import { ServiceUnavailableError } from '../auth.errors';
import { AuthService } from '../auth.service';

/** Authenticates the access cookie and sets `req.userId`. Public API of the auth module. */
@Injectable()
export class AccessTokenGuard implements CanActivate {
  constructor(private readonly auth: AuthService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<FastifyRequest>();
    try {
      req.userId = await this.auth.authenticateAccess(
        req.cookies?.[ACCESS_COOKIE],
      );
    } catch (error) {
      if (error instanceof HttpException) throw error;
      // Infrastructure failure (e.g. DB down) must not look like a bad session.
      throw new ServiceUnavailableError();
    }
    return true;
  }
}
