import { ActionListField, DescriptionField, NameField } from './rbac-fields';

/** Body of `POST` and `PUT /admin/rbac/permissions`: PUT replaces all fields. */
export class PermissionDto {
  @NameField()
  name!: string;

  @DescriptionField()
  description?: string | null;

  @ActionListField({ optional: false })
  actions!: string[];
}
