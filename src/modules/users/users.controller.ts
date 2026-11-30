import {
  Controller,
  Get,
  HttpException,
  Param,
  Req,
  Res,
  StreamableFile,
  UseGuards,
} from '@nestjs/common';
import type { FastifyReply, FastifyRequest } from 'fastify';

import { CurrentUserId } from '@/modules/auth/decorators/current-user-id.decorator';
import { RequirePermission } from '@/modules/rbac/decorators/require-permission.decorator';

import { ProfileThrottlerGuard } from './guards/profile-throttler.guard';
import { UserIdParamDto } from './dto/user-id-param.dto';
import { ProfileService } from './profile.service';
import { UsersAuditService, UsersReadContext } from './users-audit.service';
import {
  UserNotFoundError,
  UsersServiceUnavailableError,
} from './users.errors';
import { SafeProfile } from './users.types';

/**
 * Reads of a user's own or (with `read_any`) another user's profile. The
 * global AccessGuard has already checked the session, `read` and, for a
 * foreign id, `read_any`. Self successes are not audited.
 */
@UseGuards(ProfileThrottlerGuard)
@Controller('users')
export class UsersController {
  constructor(
    private readonly profile: ProfileService,
    private readonly audit: UsersAuditService,
  ) {}

  @Get(':userId')
  @RequirePermission('users', 'read', {
    foreign: { param: 'userId', action: 'read_any' },
  })
  async getProfile(
    @Param() { userId }: UserIdParamDto,
    @CurrentUserId() actorUserId: string,
    @Req() req: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<SafeProfile> {
    const report = this.reporter('profile', userId, actorUserId, req, reply);
    let profile: SafeProfile | null;
    try {
      profile = await this.profile.getProfile(userId);
    } catch (error) {
      throw report.failed(error);
    }
    if (profile === null) {
      throw report.fail('not_found', new UserNotFoundError());
    }
    report.success();

    return profile;
  }

  @Get(':userId/photo')
  @RequirePermission('users', 'read', {
    foreign: { param: 'userId', action: 'read_any' },
  })
  async getPhoto(
    @Param() { userId }: UserIdParamDto,
    @CurrentUserId() actorUserId: string,
    @Req() req: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<StreamableFile> {
    const report = this.reporter('photo', userId, actorUserId, req, reply);
    let result: Awaited<ReturnType<ProfileService['openPhoto']>>;
    try {
      result = await this.profile.openPhoto(userId);
    } catch (error) {
      throw report.failed(error);
    }

    switch (result.kind) {
      case 'found':
        // Headers only on success: a static @Header would also mark 400/404/503.
        try {
          report.success();
          void reply.header('Cache-Control', 'private, max-age=300');
          void reply.header('X-Content-Type-Options', 'nosniff');
          return new StreamableFile(result.body, { type: 'image/webp' });
        } catch (error) {
          result.body.destroy();
          throw error;
        }
      case 'not_found':
        throw report.fail('not_found', new UserNotFoundError());
      case 'inconsistent':
        throw report.fail(
          'inconsistent',
          new UsersServiceUnavailableError(),
          'storage',
        );
      case 'unavailable':
        throw report.fail(
          'unavailable',
          new UsersServiceUnavailableError(),
          'storage',
          result.errorName,
        );
    }
  }

  private reporter(
    operation: UsersReadContext['operation'],
    targetUserId: string,
    actorUserId: string,
    req: FastifyRequest,
    reply: FastifyReply,
  ) {
    const scope = targetUserId === actorUserId ? 'self' : 'foreign';
    const write = (
      result: UsersReadContext['result'],
      extra: Pick<UsersReadContext, 'dependency' | 'errorName'> = {},
    ): void =>
      this.audit.read({
        requestId: req.id,
        actorUserId,
        operation,
        scope,
        targetUserId,
        result,
        durationMs: Math.round(reply.elapsedTime),
        ...extra,
      });

    return {
      success: (): void => {
        if (scope === 'foreign') write('success');
      },
      fail: (
        result: UsersReadContext['result'],
        exception: HttpException,
        dependency?: UsersReadContext['dependency'],
        errorName?: string,
      ): HttpException => {
        write(
          result,
          dependency === undefined ? {} : { dependency, errorName },
        );
        return exception;
      },
      /** A service rejection: an HttpException passes, anything else is the database. */
      failed: (error: unknown): HttpException => {
        if (error instanceof HttpException) return error;
        write('unavailable', {
          dependency: 'database',
          errorName: error instanceof Error ? error.name : 'UnknownError',
        });
        return new UsersServiceUnavailableError();
      },
    };
  }
}
