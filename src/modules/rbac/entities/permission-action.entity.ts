import { Entity, JoinColumn, ManyToOne, PrimaryColumn } from 'typeorm';

import { Permission } from './permission.entity';

@Entity('permission_actions')
export class PermissionAction {
  @PrimaryColumn({
    name: 'permission_id',
    type: 'uuid',
    primaryKeyConstraintName: 'PK_permission_actions',
  })
  permissionId!: string;

  @PrimaryColumn({
    type: 'varchar',
    length: 64,
    primaryKeyConstraintName: 'PK_permission_actions',
  })
  name!: string;

  @ManyToOne(() => Permission, { onDelete: 'CASCADE', nullable: false })
  @JoinColumn({
    name: 'permission_id',
    foreignKeyConstraintName: 'FK_permission_actions_permission_id',
  })
  permission?: Permission;
}
