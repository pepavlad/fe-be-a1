import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryColumn,
} from 'typeorm';

// Relative on purpose: the TypeORM CLI loads entities via ts-node without the `@/` path alias.
import { ConsumedReason, LoginMethod } from '../auth.constants';

/** One email challenge of a login. At most one open (not consumed) row per user. */
@Entity('login_attempts')
@Index('UQ_login_attempts_open_user', ['userId'], {
  unique: true,
  where: '"consumed_reason" IS NULL',
})
/** Serves the latest-attempt lookup (`user_id = ? ORDER BY last_sent_at DESC`), scanned backward. */
@Index('IDX_login_attempts_user_last_sent', ['userId', 'lastSentAt'])
export class LoginAttempt {
  /** Generated in code, so the OTP hash can bind to the id before insert. */
  @PrimaryColumn('uuid', { primaryKeyConstraintName: 'PK_login_attempts' })
  id!: string;

  /** Reference to a user by id only: no relation across the module boundary. */
  @Column({ name: 'user_id', type: 'uuid' })
  userId!: string;

  @Column({ type: 'varchar', length: 16 })
  method!: LoginMethod;

  /** HMAC-SHA256 hex of the OTP (bound to the attempt id) or of the link secret. */
  @Column({ name: 'secret_hash', type: 'varchar', length: 64 })
  secretHash!: string;

  @Column({ name: 'last_sent_at', type: 'timestamptz' })
  lastSentAt!: Date;

  @Column({ type: 'int', default: 0 })
  attempts!: number;

  @Column({
    name: 'consumed_reason',
    type: 'varchar',
    length: 32,
    nullable: true,
  })
  consumedReason!: ConsumedReason | null;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
