import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
  Unique,
  UpdateDateColumn,
} from 'typeorm';

import { Permission } from './permission.entity';
import { Role } from './role.entity';

@Entity('role_grants')
@Unique('UQ_role_grants_role_permission', ['roleId', 'permissionId'])
@Index('IDX_role_grants_permission_id', ['permissionId'])
export class Grant {
  @PrimaryGeneratedColumn('uuid', {
    primaryKeyConstraintName: 'PK_role_grants',
  })
  id!: string;

  @Column({ name: 'role_id', type: 'uuid' })
  roleId!: string;

  @Column({ name: 'permission_id', type: 'uuid' })
  permissionId!: string;

  @Column({ name: 'all_actions', type: 'boolean' })
  allActions!: boolean;

  @ManyToOne(() => Role, { onDelete: 'RESTRICT', nullable: false })
  @JoinColumn({
    name: 'role_id',
    foreignKeyConstraintName: 'FK_role_grants_role_id',
  })
  role?: Role;

  @ManyToOne(() => Permission, { onDelete: 'RESTRICT', nullable: false })
  @JoinColumn({
    name: 'permission_id',
    foreignKeyConstraintName: 'FK_role_grants_permission_id',
  })
  permission?: Permission;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
