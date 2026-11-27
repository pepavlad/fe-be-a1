import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Put,
  UseFilters,
} from '@nestjs/common';

import { CurrentUserId } from '@/modules/auth/decorators/current-user-id.decorator';

import { RequirePermission } from './decorators/require-permission.decorator';
import { RoleDto } from './dto/role.dto';
import { RbacAdminFilter } from './filters/rbac-admin.filter';
import { MANAGE_ACTION, RBAC_PERMISSION } from './rbac.constants';
import { RoleView } from './rbac.types';
import { RolesService } from './roles.service';

/** Spec §1.3.2. The global `AccessGuard` checks `rbac@manage` before pipes. */
@Controller('admin/rbac/roles')
@RequirePermission(RBAC_PERMISSION, MANAGE_ACTION)
@UseFilters(RbacAdminFilter)
export class RolesController {
  constructor(private readonly roles: RolesService) {}

  @Get()
  list(): Promise<RoleView[]> {
    return this.roles.list();
  }

  @Post()
  create(
    @CurrentUserId() actor: string,
    @Body() dto: RoleDto,
  ): Promise<RoleView> {
    return this.roles.create(actor, dto);
  }

  @Put(':roleId')
  replace(
    @CurrentUserId() actor: string,
    @Param('roleId', ParseUUIDPipe) id: string,
    @Body() dto: RoleDto,
  ): Promise<RoleView> {
    return this.roles.replace(actor, id, dto);
  }

  @Delete(':roleId')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(
    @CurrentUserId() actor: string,
    @Param('roleId', ParseUUIDPipe) id: string,
  ): Promise<void> {
    return this.roles.remove(actor, id);
  }
}
