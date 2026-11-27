import { RoleIdListField } from './rbac-fields';

/** Body of `PUT /admin/rbac/users/:userId/roles`: the user's complete role set; `[]` removes every role. */
export class UserRolesDto {
  @RoleIdListField()
  roleIds!: string[];
}
