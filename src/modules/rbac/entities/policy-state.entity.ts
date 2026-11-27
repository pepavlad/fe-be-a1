import { Check, Column, Entity, PrimaryColumn } from 'typeorm';

/** Single row (id = 1); `version` is bumped on every policy change. */
@Entity('rbac_policy_state')
@Check('CHK_rbac_policy_state_singleton', '"id" = 1')
export class PolicyState {
  @PrimaryColumn({
    type: 'smallint',
    primaryKeyConstraintName: 'PK_rbac_policy_state',
  })
  id!: number;

  @Column({ type: 'integer' })
  version!: number;
}
