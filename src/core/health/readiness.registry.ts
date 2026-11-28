import { Injectable } from '@nestjs/common';

/**
 * Readiness checks registered by any module. `GET /health/ready` reports the
 * names of the checks that currently return false.
 */
@Injectable()
export class ReadinessRegistry {
  private readonly checks: { name: string; isReady: () => boolean }[] = [];

  register(name: string, isReady: () => boolean): void {
    this.checks.push({ name, isReady });
  }

  failing(): string[] {
    return this.checks.filter((c) => !c.isReady()).map((c) => c.name);
  }
}
