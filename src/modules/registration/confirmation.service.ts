import { HttpException, Inject, Injectable, Optional } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';

import { ConfirmLinkDto } from './dto/confirm-link.dto';
import { ConfirmOtpDto } from './dto/confirm-otp.dto';
import { ResendDto } from './dto/resend.dto';
import { normalizeEmail } from '@/modules/users/utils/normalize-email';
import { ROLE_ASSIGNER } from './interfaces/role-assigner.interface';
import type { RoleAssigner } from './interfaces/role-assigner.interface';
import { RegistrationAuditService } from './registration-audit.service';
import {
  CONFIRMATION_TTL_SECONDS,
  ConfirmationMethod,
  MS_PER_SECOND,
  OTP_MAX_ATTEMPTS,
  RESEND_AFTER_SECONDS,
} from './registration.constants';
import {
  AttemptsExhaustedError,
  errorReason,
  InvalidConfirmationError,
  ResendTooSoonError,
} from './registration.errors';
import {
  ActivatedUserBody,
  ConfirmationRequiredBody,
} from './registration.types';
import { addSeconds, elapsedMs } from './utils/time';
import {
  ConfirmationDeliveryService,
  DeliveryTarget,
} from './confirmation-delivery.service';
import { ConfirmationSecretsService } from './confirmation-secrets.service';
import { RegistrationAttempt } from './entities/registration-attempt.entity';

/**
 * Domain failures are returned, not thrown, from inside the transaction: a
 * throw would roll back the failed-attempt counter that must survive.
 */
type ConfirmOutcome =
  | { ok: true; attemptId: string; body: ActivatedUserBody }
  | { ok: false; error: HttpException; attemptId?: string };

function failed(error: HttpException, attemptId?: string): ConfirmOutcome {
  return { ok: false, error, attemptId };
}

/** Confirms a pending account by OTP or magic link, and re-issues the secret on resend. */
@Injectable()
export class ConfirmationService {
  constructor(
    private readonly users: UsersService,
    @InjectRepository(RegistrationAttempt)
    private readonly attempts: Repository<RegistrationAttempt>,
    private readonly secrets: ConfirmationSecretsService,
    private readonly delivery: ConfirmationDeliveryService,
    private readonly audit: RegistrationAuditService,
    @Optional()
    @Inject(ROLE_ASSIGNER)
    private readonly roleAssigner?: RoleAssigner,
  ) {}

  async confirmOtp(dto: ConfirmOtpDto): Promise<ActivatedUserBody> {
    return this.settle(await this.verifyOtp(dto), dto.attemptId);
  }

  async confirmLink(dto: ConfirmLinkDto): Promise<ActivatedUserBody> {
    return this.settle(await this.verifyLink(dto));
  }

  async resend(dto: ResendDto): Promise<ConfirmationRequiredBody> {
    const rearmed = await this.rearmAttempt(normalizeEmail(dto.email));

    // After commit: a rollback must never leave a delivered secret behind.
    await this.delivery.send(rearmed.target);

    return {
      confirmationRequired: true,
      method: rearmed.target.method,
      attemptId: rearmed.attemptId,
      expiresInSeconds: CONFIRMATION_TTL_SECONDS,
      resendAfterSeconds: RESEND_AFTER_SECONDS,
    };
  }

  /**
   * Replaces the secret of the user's attempt, restarts its TTL and zeroes the
   * counter. Works for any pending user, independent of the current flag and
   * method config: the attempt keeps the method it was issued with.
   */
  @Transactional()
  private async rearmAttempt(
    email: string,
  ): Promise<{ attemptId: string; target: DeliveryTarget }> {
    const user = await this.users.findByEmail(email);
    if (!user || user.status !== UserStatus.Pending) {
      throw new InvalidConfirmationError();
    }

    // The lock makes parallel resends queue up and see each other's lastSentAt.
    const attempt = await this.attempts.findOne({
      where: { userId: user.id },
      lock: { mode: 'pessimistic_write' },
    });
    if (!attempt) {
      throw new InvalidConfirmationError();
    }

    const now = new Date();
    const waitMs =
      RESEND_AFTER_SECONDS * MS_PER_SECOND - elapsedMs(attempt.lastSentAt, now);
    if (waitMs > 0) {
      throw new ResendTooSoonError(Math.ceil(waitMs / MS_PER_SECOND));
    }

    const issued = this.secrets.issue(attempt.method, attempt.id);
    await this.attempts.update(attempt.id, {
      secretHash: issued.secretHash,
      expiresAt: addSeconds(now, CONFIRMATION_TTL_SECONDS),
      lastSentAt: now,
      failedAttempts: 0,
      consumedAt: null,
    });

    return {
      attemptId: attempt.id,
      target: {
        userId: user.id,
        email: user.email,
        method: attempt.method,
        plain: issued.plain,
      },
    };
  }

  /** Audits the outcome and throws only after the transaction has committed. */
  private settle(
    outcome: ConfirmOutcome,
    fallbackAttemptId?: string,
  ): ActivatedUserBody {
    if (!outcome.ok) {
      this.audit.confirmation('failure', {
        attemptId: outcome.attemptId ?? fallbackAttemptId,
        reason: errorReason(outcome.error),
      });
      throw outcome.error;
    }

    this.audit.confirmation('success', {
      attemptId: outcome.attemptId,
      userId: outcome.body.id,
    });

    return outcome.body;
  }

  @Transactional()
  private async verifyOtp(dto: ConfirmOtpDto): Promise<ConfirmOutcome> {
    // The row lock serializes parallel guesses, so the 5-try limit cannot be raced.
    const attempt = await this.attempts.findOne({
      where: { id: dto.attemptId },
      lock: { mode: 'pessimistic_write' },
    });

    if (!attempt || attempt.method !== ConfirmationMethod.Otp) {
      return failed(new InvalidConfirmationError());
    }
    if (attempt.failedAttempts >= OTP_MAX_ATTEMPTS) {
      return failed(new AttemptsExhaustedError(), attempt.id);
    }

    const now = new Date();
    if (isUnusable(attempt, now)) {
      return failed(new InvalidConfirmationError(), attempt.id);
    }

    const submitted = this.secrets.hashOtp(attempt.id, dto.code);
    if (!this.secrets.matches(attempt.secretHash, submitted)) {
      const failedAttempts = attempt.failedAttempts + 1;
      await this.attempts.update(attempt.id, {
        failedAttempts,
        consumedAt: failedAttempts >= OTP_MAX_ATTEMPTS ? now : null,
      });
      return failed(new InvalidConfirmationError(), attempt.id);
    }

    return this.activate(attempt, now);
  }

  @Transactional()
  private async verifyLink(dto: ConfirmLinkDto): Promise<ConfirmOutcome> {
    const attempt = await this.attempts.findOne({
      where: {
        secretHash: this.secrets.hashLinkToken(dto.token),
        method: ConfirmationMethod.MagicLink,
      },
      lock: { mode: 'pessimistic_write' },
    });

    const now = new Date();
    if (
      !attempt ||
      attempt.method !== ConfirmationMethod.MagicLink ||
      isUnusable(attempt, now)
    ) {
      return failed(new InvalidConfirmationError(), attempt?.id);
    }

    return this.activate(attempt, now);
  }

  /** Runs inside the caller's transaction: user, role and attempt change together. */
  private async activate(
    attempt: RegistrationAttempt,
    now: Date,
  ): Promise<ConfirmOutcome> {
    const user = await this.users.findById(attempt.userId);

    if (!user || user.status !== UserStatus.Pending) {
      return failed(new InvalidConfirmationError(), attempt.id);
    }

    await this.users.activate(user.id, now);
    await this.roleAssigner?.assignUserRole(user.id);
    await this.attempts.update(attempt.id, { consumedAt: now });

    return {
      ok: true,
      attemptId: attempt.id,
      body: { id: user.id, email: user.email, status: UserStatus.Active },
    };
  }
}

/** Consumed, or expired — the expiry instant itself already counts as expired. */
function isUnusable(attempt: RegistrationAttempt, now: Date): boolean {
  return attempt.consumedAt !== null || attempt.expiresAt <= now;
}
