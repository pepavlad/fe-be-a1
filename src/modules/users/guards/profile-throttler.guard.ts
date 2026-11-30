import { ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  InjectThrottlerOptions,
  InjectThrottlerStorage,
  ThrottlerGuard,
} from '@nestjs/throttler';
import type {
  ThrottlerLimitDetail,
  ThrottlerModuleOptions,
  ThrottlerRequest,
  ThrottlerStorage,
} from '@nestjs/throttler';
import type { FastifyReply, FastifyRequest } from 'fastify';

import { UsersAuditService } from '../users-audit.service';
import {
  PROFILE_READ_FOREIGN_LIMIT,
  PROFILE_READ_SELF_LIMIT,
  PROFILE_READ_TTL_MS,
} from '../users.constants';

const NAME = 'users_read';

const isSelf = (req: FastifyRequest): boolean =>
  (req.params as Record<string, string> | undefined)?.userId === req.userId;

/**
 * Per-actor limit for profile and photo reads: 120/min on the actor's own
 * profile, 60/min on any other. One bucket per actor and scope, shared by
 * both routes. Runs after the global AccessGuard, so `req.userId` is set. The
 * app-wide `default` / `registration` / `auth` throttlers do not apply here.
 */
@Injectable()
export class ProfileThrottlerGuard extends ThrottlerGuard {
  constructor(
    @InjectThrottlerOptions() options: ThrottlerModuleOptions,
    @InjectThrottlerStorage() storageService: ThrottlerStorage,
    reflector: Reflector,
    private readonly audit: UsersAuditService,
  ) {
    super(options, storageService, reflector);
  }

  async onModuleInit(): Promise<void> {
    // Keeps commonOptions (and the getTracker / generateKey binding) wired.
    await super.onModuleInit();
    this.throttlers = [
      { name: NAME, ttl: PROFILE_READ_TTL_MS, limit: PROFILE_READ_SELF_LIMIT },
    ];
  }

  protected async handleRequest(props: ThrottlerRequest): Promise<boolean> {
    const req = props.context.switchToHttp().getRequest<FastifyRequest>();
    return super.handleRequest({
      ...props,
      limit: isSelf(req) ? PROFILE_READ_SELF_LIMIT : PROFILE_READ_FOREIGN_LIMIT,
    });
  }

  protected getTracker(req: Record<string, any>): Promise<string> {
    const request = req as FastifyRequest;
    return Promise.resolve(
      `${request.userId}:${isSelf(request) ? 'self' : 'foreign'}`,
    );
  }

  protected generateKey(
    _context: ExecutionContext,
    tracker: string,
    name: string,
  ): string {
    return `${name}:${tracker}`;
  }

  protected async throwThrottlingException(
    context: ExecutionContext,
    detail: ThrottlerLimitDetail,
  ): Promise<void> {
    const http = context.switchToHttp();
    const req = http.getRequest<FastifyRequest>();
    const reply = http.getResponse<FastifyReply>();
    const params = req.params as Record<string, string>;
    this.audit.read({
      requestId: req.id,
      actorUserId: req.userId ?? '',
      operation: context.getHandler().name === 'getPhoto' ? 'photo' : 'profile',
      scope: isSelf(req) ? 'self' : 'foreign',
      targetUserId: params.userId,
      result: 'rate_limited',
      durationMs: Math.round(reply.elapsedTime),
    });
    return super.throwThrottlingException(context, detail);
  }
}
