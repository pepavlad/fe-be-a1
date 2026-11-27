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
import { GrantDto } from './dto/grant.dto';
import { RbacAdminFilter } from './filters/rbac-admin.filter';
import { GrantsService } from './grants.service';
import { MANAGE_ACTION, RBAC_PERMISSION } from './rbac.constants';
import { GrantView } from './rbac.types';

/** Spec §1.3.4. The global `AccessGuard` checks `rbac@manage` before pipes. */
@Controller('admin/rbac/grants')
@RequirePermission(RBAC_PERMISSION, MANAGE_ACTION)
@UseFilters(RbacAdminFilter)
export class GrantsController {
  constructor(private readonly grants: GrantsService) {}

  @Get()
  list(): Promise<GrantView[]> {
    return this.grants.list();
  }

  @Post()
  create(
    @CurrentUserId() actor: string,
    @Body() dto: GrantDto,
  ): Promise<GrantView> {
    return this.grants.create(actor, dto);
  }

  @Put(':grantId')
  replace(
    @CurrentUserId() actor: string,
    @Param('grantId', ParseUUIDPipe) id: string,
    @Body() dto: GrantDto,
  ): Promise<GrantView> {
    return this.grants.replace(actor, id, dto);
  }

  @Delete(':grantId')
  @HttpCode(HttpStatus.NO_CONTENT)
  remove(
    @CurrentUserId() actor: string,
    @Param('grantId', ParseUUIDPipe) id: string,
  ): Promise<void> {
    return this.grants.remove(actor, id);
  }
}
