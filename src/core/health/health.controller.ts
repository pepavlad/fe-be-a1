import { Controller, Get } from '@nestjs/common';
import { HealthCheck } from '@nestjs/terminus';

import { HealthService } from './health.service';
import { Public } from '@/core/access/public.decorator';
import { ConfigService } from '@/core/config/config.service';

@Public()
@Controller('health')
export class HealthController {
  constructor(
    private readonly healthService: HealthService,
    private readonly configService: ConfigService,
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
}
