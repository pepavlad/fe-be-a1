# Health Module

The Health module provides a health check endpoint at `GET /health` and a readiness endpoint at `GET /health/ready`. Both are `@Public()`.

## Enable / Disable

The health check is controlled by the `HEALTH_CHECK_ENABLED` environment variable:

| Value   | Behavior                            |
| ------- | ----------------------------------- |
| `true`  | Full health check is performed      |
| `false` | Returns an empty response (default) |

Add to your `.env` file:

```env
HEALTH_CHECK_ENABLED=true
```

**Note:** When disabled (default), the endpoint still responds but skips all health indicators and returns `{ status: 'ok', details: {} }`.

## Readiness: `GET /health/ready`

Answers `200 { status: 'ok' }` when every registered readiness check passes and `503 { status: 'error', failing: [...] }` with the names of the failing checks otherwise. It ignores `HEALTH_CHECK_ENABLED`.

Modules register checks in `ReadinessRegistry` (`readiness.registry.ts`, `register(name, isReady)`). The only check today is `route_configuration`, registered by RBAC's `RouteDeclarationsService`: it fails while any route has a missing or conflicting access declaration (`@Public()` together with a permission pair or a receipt, or no declaration at all). The app still starts and serves traffic; such a route answers 503 `authorization_unavailable`. Missing JWT keys and an unloaded initial policy snapshot abort startup instead, so they never show up here.

**The endpoint is public in the app.** Restricting it to internal infrastructure (load balancer, orchestrator) is the reverse proxy's job; do not expose `/health/ready` to the internet, because the body names the failing checks.

## Adding New Health Checks

To add custom health indicators, modify `health.service.ts`:

```typescript
import { Injectable } from '@nestjs/common';
import {
  HealthCheckService,
  HttpHealthIndicator,
  MemoryHealthIndicator,
} from '@nestjs/terminus';

@Injectable()
export class HealthService {
  constructor(
    private readonly healthCheckService: HealthCheckService,
    private readonly http: HttpHealthIndicator,
    private readonly memory: MemoryHealthIndicator,
  ) {}

  checkHealth() {
    return this.healthCheckService.check([
      // Check external service
      () => this.http.pingCheck('api', 'https://api.example.com'),
      // Check memory heap
      () => this.memory.checkHeap('memory_heap', 150 * 1024 * 1024),
    ]);
  }
}
```

For the full list of available health indicators and custom indicator creation, see the official NestJS documentation:
**[https://docs.nestjs.com/recipes/terminus](https://docs.nestjs.com/recipes/terminus)**
