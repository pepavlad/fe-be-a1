import { DescriptionField, NameField } from './rbac-fields';

/** Body of `POST` and `PUT /admin/rbac/roles`: PUT replaces both fields. */
export class RoleDto {
  @NameField()
  name!: string;

  @DescriptionField()
  description?: string | null;
}
