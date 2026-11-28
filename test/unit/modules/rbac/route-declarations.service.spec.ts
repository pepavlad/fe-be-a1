import { Controller, Get } from '@nestjs/common';
import { MetadataScanner } from '@nestjs/core';

import { RequirePermission } from '@/modules/rbac/decorators/require-permission.decorator';
import { RouteDeclarationsService } from '@/modules/rbac/route-declarations.service';

@Controller('ok')
class Valid {
  @Get()
  @RequirePermission('docs', 'read')
  read() {}

  helper() {}
}

@Controller('bare')
class Bare {
  @Get()
  unmarked() {}
}

describe('RouteDeclarationsService', () => {
  it('records bad routes, audits them and registers a failing check', () => {
    const discovery = {
      getControllers: () => [
        { metatype: Valid, instance: new Valid() },
        { metatype: Bare, instance: new Bare() },
        { metatype: undefined, instance: {} },
      ],
    };
    const audit = { routeInvalid: jest.fn() };
    const registry = { register: jest.fn() };
    const service = new RouteDeclarationsService(
      discovery as never,
      new MetadataScanner(),
      audit as never,
      registry as never,
    );

    service.onModuleInit();

    expect(service.invalid).toEqual(['Bare.unmarked']);
    expect(audit.routeInvalid).toHaveBeenCalledTimes(1);
    expect(audit.routeInvalid).toHaveBeenCalledWith({
      operation: 'Bare.unmarked',
      reason: 'missing',
    });
    expect(registry.register).toHaveBeenCalledWith(
      'route_configuration',
      expect.any(Function),
    );
    const [, check] = registry.register.mock.calls[0] as [
      string,
      () => boolean,
    ];
    expect(check()).toBe(false);
  });
});
