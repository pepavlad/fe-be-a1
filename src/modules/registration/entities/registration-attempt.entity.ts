import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryGeneratedColumn,
  Unique,
} from 'typeorm';

// Relative on purpose: the TypeORM CLI loads entities via ts-node without the `@/` path alias.
import { ConfirmationMethod } from '../registration.constants';

/** One row per pending user; resend rewrites the row instead of adding a new one. */
@Entity('registration_attempts')
@Unique('UQ_registration_attempts_user_id', ['userId'])
@Index('IDX_registration_attempts_secret_hash', ['secretHash'])
export class RegistrationAttempt {
  @PrimaryGeneratedColumn('uuid', {
    primaryKeyConstraintName: 'PK_registration_attempts',
  })
  id!: string;

  /** Reference to a user by id only: entities of other modules are not related across the module boundary. */
  @Column({ name: 'user_id', type: 'uuid' })
  userId!: string;

  @Column({ type: 'varchar', length: 16 })
  method!: ConfirmationMethod;

  /** HMAC-SHA256 hex of the OTP (bound to the attempt id) or of the link token. */
  @Column({ name: 'secret_hash', type: 'varchar', length: 64 })
  secretHash!: string;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'last_sent_at', type: 'timestamptz' })
  lastSentAt!: Date;

  @Column({ name: 'failed_attempts', type: 'int', default: 0 })
  failedAttempts!: number;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
