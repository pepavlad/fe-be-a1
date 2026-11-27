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
import { PermissionDto } from './dto/permission.dto';
import { RbacAdminFilter } from './filters/rbac-admin.filter';
import { MANAGE_ACTION, RBAC_PERMISSION } from './rbac.constants';
import { PermissionView } from './rbac.types';
import { PermissionsService } from './permissions.service';

/** Spec §1.3.3. The global `AccessGuard` checks `rbac@manage` before pipes. */
@Controller('admin/rbac/permissions')
@RequirePermission(RBAC_PERMISSION, MANAGE_ACTION)
@UseFilters(RbacAdminFilter)
export class PermissionsController {
  constructor(private readonly permissions: PermissionsService) {}

  @Get()
  list(): Promise<PermissionView[]> {
    return this.permissions.list();
  }

  @Post()
  create(
    @CurrentUserId() actor: string,
    @Body() dto: PermissionDto,
  ): Promise<PermissionView> {
    return this.permissions.create(actor, dto);
  }

  @Put(':permissionId')
  replace(
    @CurrentUserId() actor: string,
    @Param('permissionId', ParseUUIDPipe) id: string,
    @Body() dto: PermissionDto,
  ): Promise<PermissionView> {
    return this.permissions.replace(actor, id, dto);
  }

  @Delete(':permissionId')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(
    @CurrentUserId() actor: string,
    @Param('permissionId', ParseUUIDPipe) id: string,
  ): Promise<void> {
    return this.permissions.remove(actor, id);
  }
}
