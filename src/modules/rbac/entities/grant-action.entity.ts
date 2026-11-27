import { Entity, JoinColumn, ManyToOne, PrimaryColumn } from 'typeorm';

import { Grant } from './grant.entity';

@Entity('role_grant_actions')
export class GrantAction {
  @PrimaryColumn({
    name: 'grant_id',
    type: 'uuid',
    primaryKeyConstraintName: 'PK_role_grant_actions',
  })
  grantId!: string;

  @PrimaryColumn({
    type: 'varchar',
    length: 64,
    primaryKeyConstraintName: 'PK_role_grant_actions',
  })
  action!: string;

  @ManyToOne(() => Grant, { onDelete: 'CASCADE', nullable: false })
  @JoinColumn({
    name: 'grant_id',
    foreignKeyConstraintName: 'FK_role_grant_actions_grant_id',
  })
  grant?: Grant;
}
