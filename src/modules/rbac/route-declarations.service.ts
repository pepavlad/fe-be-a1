import { Injectable, OnModuleInit } from '@nestjs/common';
import { PATH_METADATA } from '@nestjs/common/constants';
import { DiscoveryService, MetadataScanner, Reflector } from '@nestjs/core';

import { ReadinessRegistry } from '@/core/health/readiness.registry';

import { resolveDeclaration } from './guards/route-declaration';
import { RbacAuditService } from './rbac-audit.service';

/**
 * Scans every controller route at bootstrap. Bad declarations are logged and
 * make `GET /health/ready` fail; the app still starts.
 */
@Injectable()
export class RouteDeclarationsService implements OnModuleInit {
  private readonly reflector = new Reflector();
  private readonly found: string[] = [];

  constructor(
    private readonly discovery: DiscoveryService,
    private readonly scanner: MetadataScanner,
    private readonly audit: RbacAuditService,
    private readonly registry: ReadinessRegistry,
  ) {}

  get invalid(): readonly string[] {
    return this.found;
  }

  onModuleInit(): void {
    for (const wrapper of this.discovery.getControllers()) {
      const cls = wrapper.metatype;
      if (!cls || typeof cls !== 'function') continue;
      const prototype = cls.prototype as Record<string, unknown>;
      for (const name of this.scanner.getAllMethodNames(prototype)) {
        const handler = prototype[name];
        if (
          typeof handler !== 'function' ||
          !Reflect.hasMetadata(PATH_METADATA, handler)
        ) {
          continue;
        }
        const decl = resolveDeclaration(this.reflector, handler, cls);
        if (decl.kind === 'invalid') {
          const operation = `${cls.name}.${name}`;
          this.found.push(operation);
          this.audit.routeInvalid({ operation, reason: decl.reason });
        }
      }
    }
    this.registry.register(
      'route_configuration',
      () => this.invalid.length === 0,
    );
  }
}
