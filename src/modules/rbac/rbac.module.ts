import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { UsersModule } from '@/modules/users/users.module';

import { GrantAction } from './entities/grant-action.entity';
import { Grant } from './entities/grant.entity';
import { PermissionAction } from './entities/permission-action.entity';
import { Permission } from './entities/permission.entity';
import { PolicyState } from './entities/policy-state.entity';
import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { PolicyStateService } from './policy-state.service';
import { PolicyService } from './policy.service';
import { RbacAuditService } from './rbac-audit.service';
import { RbacBootstrapService } from './rbac-bootstrap.service';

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
  ],
  providers: [
    PolicyStateService,
    PolicyService,
    RbacAuditService,
    RbacBootstrapService,
  ],
})
export class RbacModule {}
