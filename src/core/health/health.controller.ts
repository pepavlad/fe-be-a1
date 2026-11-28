import { Controller, Get, Res } from '@nestjs/common';
import { HealthCheck } from '@nestjs/terminus';
import type { FastifyReply } from 'fastify';

import { HealthService } from './health.service';
import { ReadinessRegistry } from './readiness.registry';
import { Public } from '@/core/access/public.decorator';
import { ConfigService } from '@/core/config/config.service';

@Public()
@Controller('health')
export class HealthController {
  constructor(
    private readonly healthService: HealthService,
    private readonly configService: ConfigService,
    private readonly readiness: ReadinessRegistry,
  ) {}

  @Get()
  @HealthCheck()
  async check() {
    const isHealthCheckEnabled =
      String(this.configService.get('HEALTH_CHECK_ENABLED')) === 'true';

    if (!isHealthCheckEnabled) {
      return this.healthService.getEmptyResponse();
    }

    return this.healthService.checkHealth();
  }

  /** Ignores `HEALTH_CHECK_ENABLED`: 503 while any readiness check fails. */
  @Get('ready')
  ready(@Res({ passthrough: true }) reply: FastifyReply) {
    const failing = this.readiness.failing();
    if (failing.length === 0) return { status: 'ok' };
    void reply.status(503);
    return { status: 'error', failing };
  }
}
