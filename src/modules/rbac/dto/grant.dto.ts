import { Transform } from 'class-transformer';
import { IsUUID } from 'class-validator';

import { ActionListField, lowercaseId } from './rbac-fields';

/**
 * Body of `POST` and `PUT /admin/rbac/grants`. `actions` absent or `[]` means
 * every current and future action of the permission.
 */
export class GrantDto {
  @Transform(({ value }: { value: unknown }) => lowercaseId(value))
  @IsUUID()
  roleId!: string;

  @Transform(({ value }: { value: unknown }) => lowercaseId(value))
  @IsUUID()
  permissionId!: string;

  @ActionListField({ optional: true })
  actions?: string[];
}
