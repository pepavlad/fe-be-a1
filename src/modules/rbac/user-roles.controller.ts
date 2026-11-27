import {
  Body,
  Controller,
  Get,
  Param,
  ParseUUIDPipe,
  Put,
  UseFilters,
} from '@nestjs/common';

import { CurrentUserId } from '@/modules/auth/decorators/current-user-id.decorator';

import { RequirePermission } from './decorators/require-permission.decorator';
import { UserRolesDto } from './dto/user-roles.dto';
import { RbacAdminFilter } from './filters/rbac-admin.filter';
import { MANAGE_ACTION, RBAC_PERMISSION } from './rbac.constants';
import { UserRolesView } from './rbac.types';
import { UserRolesService } from './user-roles.service';

/** Spec §1.3.5. The global `AccessGuard` checks `rbac@manage` before pipes. */
@Controller('admin/rbac/users/:userId/roles')
@RequirePermission(RBAC_PERMISSION, MANAGE_ACTION)
@UseFilters(RbacAdminFilter)
export class UserRolesController {
  constructor(private readonly userRoles: UserRolesService) {}

  @Get()
  get(@Param('userId', ParseUUIDPipe) userId: string): Promise<UserRolesView> {
    return this.userRoles.get(userId);
  }

  @Put()
  replace(
    @CurrentUserId() actor: string,
    @Param('userId', ParseUUIDPipe) userId: string,
    @Body() dto: UserRolesDto,
  ): Promise<UserRolesView> {
    return this.userRoles.replace(actor, userId, dto.roleIds);
  }
}
