import { HttpException, Injectable, Logger } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'crypto';
import { IsNull, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import {
  hmacSha256Hex,
  randomBase64Url,
  randomDigits,
  safeEqualHex,
} from '@/core/crypto/secrets';
import { MailService } from '@/modules/mail/mail.service';
import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';
import type { UserRecord } from '@/modules/users/users.types';

import { AuthConfig } from './auth.config';
import {
  CHALLENGE_TTL_SECONDS,
  ConsumedReason,
  LINK_SECRET_BYTES,
  LoginMethod,
  OTP_LENGTH,
  OTP_MAX_ATTEMPTS,
  RESEND_AFTER_SECONDS,
} from './auth.constants';
import {
  AttemptsExhaustedError,
  InvalidConfirmationError,
  InvalidCredentialsError,
  MailUnavailableError,
  ResendTooSoonError,
} from './auth.errors';
import type { ChallengeBody, ResendBody, TokenPair } from './auth.types';
import { LoginAttempt } from './entities/login-attempt.entity';
import { TokenService } from './token.service';
import { loginLinkEmail, loginOtpEmail } from './templates/login-email';

const MS_PER_SECOND = 1000;

/** What to mail once the transaction has committed. */
interface Delivery {
  attemptId: string;
  userId: string;
  email: string;
  method: LoginMethod;
  /** OTP code or link secret; never leaves the process except in the mail. */
  plain: string;
}

/**
 * Domain failures are returned, not thrown, from inside a transaction that
 * wrote something: a throw would roll that write back.
 */
type Outcome =
  | { ok: true; delivery: Delivery }
  | { ok: false; error: HttpException };

type ConfirmOutcome =
  | { ok: true; pair: TokenPair }
  | { ok: false; error: HttpException };

export interface ConfirmInput {
  attemptId: string;
  method: LoginMethod;
  secret: string;
}

/** Email challenge of a login: starts it, re-issues its secret and confirms it. */
@Injectable()
export class LoginChallengeService {
  private readonly logger = new Logger(LoginChallengeService.name);

  constructor(
    private readonly users: UsersService,
    @InjectRepository(LoginAttempt)
    private readonly attempts: Repository<LoginAttempt>,
    private readonly mail: MailService,
    private readonly config: AuthConfig,
    private readonly tokens: TokenService,
  ) {}

  /** Opens a new challenge for an already authenticated active user. */
  async start(user: UserRecord): Promise<ChallengeBody> {
    // Cheap pre-check without a lock: a flood of logins never queues on the row lock.
    const latest = await this.findLatest(user.id);
    if (latest) {
      this.assertPauseOver(latest, new Date());
    }

    const delivery = await this.open(user.id);

    // After commit: a rollback must never leave a delivered secret behind.
    await this.deliver(delivery, () => this.failureBody(delivery));

    return {
      confirmationRequired: true,
      method: delivery.method,
      attemptId: delivery.attemptId,
      expiresInSeconds: CHALLENGE_TTL_SECONDS,
      resendAfterSeconds: RESEND_AFTER_SECONDS,
    };
  }

  /** Re-issues the secret of an attempt, even an expired one, keeping its method. */
  async resend(attemptId: string): Promise<ResendBody> {
    const known = await this.attempts.findOne({ where: { id: attemptId } });
    if (!known) {
      throw new InvalidConfirmationError();
    }

    const outcome = await this.rearm(known.userId, attemptId);
    if (!outcome.ok) {
      throw outcome.error;
    }

    await this.deliver(outcome.delivery, () => new MailUnavailableError());

    return {
      method: outcome.delivery.method,
      attemptId,
      expiresInSeconds: CHALLENGE_TTL_SECONDS,
      resendAfterSeconds: RESEND_AFTER_SECONDS,
    };
  }

  /** Exchanges a correct secret for a token pair; failures are thrown after the commit. */
  async confirm(input: ConfirmInput): Promise<TokenPair> {
    // Unlocked read only to learn the user for the lock order; re-read under the lock.
    const known = await this.attempts.findOne({
      where: { id: input.attemptId },
    });
    if (!known) {
      throw new InvalidConfirmationError();
    }

    const outcome = await this.verifyAndConsume(known.userId, input);
    if (!outcome.ok) {
      throw outcome.error;
    }

    return outcome.pair;
  }

  /** Lock order: user row, then attempt row. A throw from signing rolls everything back. */
  @Transactional()
  private async verifyAndConsume(
    userId: string,
    input: ConfirmInput,
  ): Promise<ConfirmOutcome> {
    const user = await this.users.findByIdForUpdate(userId);
    const attempt = await this.attempts.findOne({
      where: { id: input.attemptId },
      lock: { mode: 'pessimistic_write' },
    });
    if (!attempt) {
      return { ok: false, error: new InvalidConfirmationError() };
    }

    if (attempt.consumedReason === ConsumedReason.AttemptsExhausted) {
      return { ok: false, error: new AttemptsExhaustedError() };
    }
    const now = new Date();
    if (
      attempt.consumedReason !== null ||
      now.getTime() >=
        attempt.lastSentAt.getTime() + CHALLENGE_TTL_SECONDS * MS_PER_SECOND
    ) {
      return { ok: false, error: new InvalidConfirmationError() };
    }

    if (!user || user.status !== UserStatus.Active) {
      await this.attempts.update(attempt.id, {
        consumedReason: ConsumedReason.UserInactive,
        consumedAt: now,
      });
      return { ok: false, error: new InvalidCredentialsError() };
    }

    if (input.method !== attempt.method) {
      return { ok: false, error: new InvalidConfirmationError() };
    }

    if (!this.secretMatches(attempt, input.secret)) {
      if (attempt.method === LoginMethod.MagicLink) {
        return { ok: false, error: new InvalidConfirmationError() };
      }
      const tries = attempt.attempts + 1;
      await this.attempts.update(
        attempt.id,
        tries >= OTP_MAX_ATTEMPTS
          ? {
              attempts: tries,
              consumedReason: ConsumedReason.AttemptsExhausted,
              consumedAt: now,
            }
          : { attempts: tries },
      );
      return { ok: false, error: new InvalidConfirmationError() };
    }

    // Before the update: if signing throws, the attempt stays open.
    const pair = this.tokens.issuePair(user.id);
    await this.attempts.update(attempt.id, {
      consumedReason: ConsumedReason.Confirmed,
      consumedAt: now,
    });

    return { ok: true, pair };
  }

  private secretMatches(attempt: LoginAttempt, secret: string): boolean {
    const key = this.config.hmacKey;
    const actual =
      attempt.method === LoginMethod.Otp
        ? hmacSha256Hex(key, `${attempt.id}:${secret}`)
        : hmacSha256Hex(key, secret);

    return safeEqualHex(attempt.secretHash, actual);
  }

  /** Lock order: user row, then attempt row. Nothing is written before the checks pass. */
  @Transactional()
  private async open(userId: string): Promise<Delivery> {
    const user = await this.users.findByIdForUpdate(userId);
    if (!user || user.status !== UserStatus.Active) {
      throw new InvalidCredentialsError();
    }

    // The user row lock serializes this re-check, so the latest attempt needs no lock.
    const now = new Date();
    const latest = await this.findLatest(userId);
    if (latest) {
      this.assertPauseOver(latest, now);
    }

    const open = await this.attempts.findOne({
      where: { userId, consumedReason: IsNull() },
      lock: { mode: 'pessimistic_write' },
    });
    if (open) {
      await this.attempts.update(open.id, {
        consumedReason: ConsumedReason.Replaced,
        consumedAt: now,
      });
    }

    const method = this.config.method;
    const id = randomUUID();
    const issued = this.issueSecret(method, id);
    await this.attempts.save(
      this.attempts.create({
        id,
        userId,
        method,
        secretHash: issued.secretHash,
        lastSentAt: now,
        attempts: 0,
      }),
    );

    return {
      attemptId: id,
      userId,
      email: user.email,
      method,
      plain: issued.plain,
    };
  }

  @Transactional()
  private async rearm(userId: string, attemptId: string): Promise<Outcome> {
    const user = await this.users.findByIdForUpdate(userId);
    const attempt = await this.attempts.findOne({
      where: { id: attemptId },
      lock: { mode: 'pessimistic_write' },
    });
    if (!attempt) {
      return { ok: false, error: new InvalidConfirmationError() };
    }

    if (attempt.consumedReason === ConsumedReason.AttemptsExhausted) {
      return { ok: false, error: new AttemptsExhaustedError() };
    }
    if (attempt.consumedReason !== null) {
      return { ok: false, error: new InvalidConfirmationError() };
    }

    const now = new Date();
    if (!user || user.status !== UserStatus.Active) {
      await this.attempts.update(attempt.id, {
        consumedReason: ConsumedReason.UserInactive,
        consumedAt: now,
      });
      return { ok: false, error: new InvalidCredentialsError() };
    }

    const waitSeconds = this.remainingPause(attempt, now);
    if (waitSeconds > 0) {
      return { ok: false, error: new ResendTooSoonError(waitSeconds) };
    }

    const issued = this.issueSecret(attempt.method, attempt.id);
    await this.attempts.update(attempt.id, {
      secretHash: issued.secretHash,
      lastSentAt: now,
      attempts: 0,
    });

    return {
      ok: true,
      delivery: {
        attemptId: attempt.id,
        userId: user.id,
        email: user.email,
        method: attempt.method,
        plain: issued.plain,
      },
    };
  }

  /**
   * The user's most recently sent attempt, whatever its consumed_reason. The
   * login pause is measured from it, so an exhausted or confirmed attempt
   * still holds off a new one: 5 wrong codes cannot be followed at once by 5 more.
   */
  private findLatest(userId: string): Promise<LoginAttempt | null> {
    return this.attempts.findOne({
      where: { userId },
      order: { lastSentAt: 'DESC' },
    });
  }

  private assertPauseOver(attempt: LoginAttempt, now: Date): void {
    const waitSeconds = this.remainingPause(attempt, now);
    if (waitSeconds > 0) {
      throw new ResendTooSoonError(waitSeconds);
    }
  }

  /** Whole seconds left of the resend pause, rounded up; 0 when it is over. */
  private remainingPause(attempt: LoginAttempt, now: Date): number {
    const waitMs =
      RESEND_AFTER_SECONDS * MS_PER_SECOND -
      (now.getTime() - attempt.lastSentAt.getTime());

    return waitMs > 0 ? Math.ceil(waitMs / MS_PER_SECOND) : 0;
  }

  private issueSecret(
    method: LoginMethod,
    attemptId: string,
  ): { plain: string; secretHash: string } {
    const key = this.config.hmacKey;

    if (method === LoginMethod.Otp) {
      const plain = randomDigits(OTP_LENGTH);
      return {
        plain,
        secretHash: hmacSha256Hex(key, `${attemptId}:${plain}`),
      };
    }

    const plain = randomBase64Url(LINK_SECRET_BYTES);
    return { plain, secretHash: hmacSha256Hex(key, plain) };
  }

  private failureBody(delivery: Delivery) {
    return new MailUnavailableError({
      confirmationRequired: true,
      method: delivery.method,
      attemptId: delivery.attemptId,
      retryAfterSeconds: RESEND_AFTER_SECONDS,
    });
  }

  private async deliver(
    { attemptId, email, method, plain }: Delivery,
    onFailure: () => MailUnavailableError,
  ): Promise<void> {
    const content =
      method === LoginMethod.Otp
        ? loginOtpEmail(plain, CHALLENGE_TTL_SECONDS)
        : loginLinkEmail(
            this.buildLinkUrl(attemptId, plain),
            CHALLENGE_TTL_SECONDS,
          );

    try {
      await this.mail.send({ to: email, ...content });
    } catch (error: unknown) {
      // Message only: the secret must never reach the log, and stacks may quote arguments.
      this.logger.error(
        `Login email failed: ${error instanceof Error ? error.message : 'unknown error'}`,
      );
      throw onFailure();
    }
  }

  /** The secret rides in the fragment, so it never reaches server logs or Referer. */
  private buildLinkUrl(attemptId: string, secret: string): string {
    const url = new URL(this.config.linkBaseUrl);
    url.hash = `token=${attemptId}.${secret}`;

    return url.toString();
  }
}
