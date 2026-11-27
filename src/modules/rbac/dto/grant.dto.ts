import { Transform } from 'class-transformer';
import { IsUUID } from 'class-validator';

import { ActionListField } from './rbac-fields';

const lowercaseId = ({ value }: { value: unknown }): unknown =>
  typeof value === 'string' ? value.toLowerCase() : value;

/**
 * Body of `POST` and `PUT /admin/rbac/grants`. `actions` absent or `[]` means
 * every current and future action of the permission.
 */
export class GrantDto {
  @Transform(lowercaseId)
  @IsUUID()
  roleId!: string;

  @Transform(lowercaseId)
  @IsUUID()
  permissionId!: string;

  @ActionListField({ optional: true })
  actions?: string[];
}
