import { Module } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';
import { TypeOrmModule } from '@nestjs/typeorm';

import { HealthModule } from '@/core/health/health.module';
import { AuthModule } from '@/modules/auth/auth.module';
import { UsersModule } from '@/modules/users/users.module';

import { GrantAction } from './entities/grant-action.entity';
import { Grant } from './entities/grant.entity';
import { PermissionAction } from './entities/permission-action.entity';
import { Permission } from './entities/permission.entity';
import { PolicyState } from './entities/policy-state.entity';
import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { AccessGuard } from './guards/access.guard';
import { GrantsController } from './grants.controller';
import { GrantsService } from './grants.service';
import { PolicyStateService } from './policy-state.service';
import { PolicyWriter } from './policy-writer.service';
import { PolicyService } from './policy.service';
import { RbacAuditService } from './rbac-audit.service';
import { RouteDeclarationsService } from './route-declarations.service';
import { RbacBootstrapService } from './rbac-bootstrap.service';
import { PermissionsController } from './permissions.controller';
import { PermissionsService } from './permissions.service';
import { RolesController } from './roles.controller';
import { RolesService } from './roles.service';
import { UserRolesController } from './user-roles.controller';
import { UserRolesService } from './user-roles.service';

/**
 * Registers `AccessGuard` globally: every route not `@Public()` needs a
 * `@RequirePermission`. Exports `UserRolesService` for registration's
 * `ROLE_ASSIGNER` (default `user` role on activation).
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([
      PolicyState,
      Role,
      Permission,
      PermissionAction,
      Grant,
      GrantAction,
      UserRole,
    ]),
    UsersModule,
    AuthModule,
    DiscoveryModule,
    HealthModule,
  ],
  controllers: [
    RolesController,
    PermissionsController,
    GrantsController,
    UserRolesController,
  ],
  providers: [
    PolicyStateService,
    PolicyService,
    RbacAuditService,
    RbacBootstrapService,
    PolicyWriter,
    RouteDeclarationsService,
    RolesService,
    PermissionsService,
    GrantsService,
    UserRolesService,
    { provide: APP_GUARD, useClass: AccessGuard },
  ],
  exports: [UserRolesService],
})
export class RbacModule {}
