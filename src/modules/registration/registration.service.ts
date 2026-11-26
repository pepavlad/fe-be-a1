import { randomUUID } from 'crypto';

import { Inject, Injectable, Optional } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { HashingService } from '@/modules/users/hashing.service';
import { UserEmailTakenError } from '@/modules/users/users.errors';
import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';
import type { UserRecord } from '@/modules/users/users.types';

import { ConfirmationDeliveryService } from './confirmation-delivery.service';
import { ConfirmationSecretsService } from './confirmation-secrets.service';
import { RegistrationAttempt } from './entities/registration-attempt.entity';
import { RegisterDto } from './dto/register.dto';
import { normalizeEmail } from '@/modules/users/utils/normalize-email';
import { ROLE_ASSIGNER } from './interfaces/role-assigner.interface';
import type { RoleAssigner } from './interfaces/role-assigner.interface';
import { RegistrationAuditService } from './registration-audit.service';
import { RegistrationConfig } from './registration.config';
import {
  CONFIRMATION_TTL_SECONDS,
  ConfirmationMethod,
  RESEND_AFTER_SECONDS,
} from './registration.constants';
import { EmailTakenError, errorReason } from './registration.errors';
import { RegisterResult } from './registration.types';
import { addSeconds } from './utils/time';

type CreatedAccount =
  | { kind: 'active'; user: UserRecord }
  | {
      kind: 'pending';
      user: UserRecord;
      attemptId: string;
      method: ConfirmationMethod;
      plain: string;
    };

/** Creates the account; confirmation of a pending one lives in ConfirmationService. */
@Injectable()
export class RegistrationService {
  constructor(
    private readonly users: UsersService,
    @InjectRepository(RegistrationAttempt)
    private readonly attempts: Repository<RegistrationAttempt>,
    private readonly hasher: HashingService,
    private readonly secrets: ConfirmationSecretsService,
    private readonly delivery: ConfirmationDeliveryService,
    private readonly config: RegistrationConfig,
    private readonly audit: RegistrationAuditService,
    @Optional()
    @Inject(ROLE_ASSIGNER)
    private readonly roleAssigner?: RoleAssigner,
  ) {}

  async register(dto: RegisterDto): Promise<RegisterResult> {
    const email = normalizeEmail(dto.email);

    try {
      const created = await this.createAccount(email, dto.password);
      const result = await this.finishRegistration(created);

      this.audit.registrationAttempt('success', {
        email,
        userId: created.user.id,
      });

      return result;
    } catch (error: unknown) {
      this.audit.registrationAttempt('failure', {
        email,
        reason: errorReason(error),
      });
      throw error;
    }
  }

  private async createAccount(
    email: string,
    password: string,
  ): Promise<CreatedAccount> {
    // Any status counts: a pending account still owns the email.
    if (await this.users.existsByEmail(email)) {
      throw new EmailTakenError();
    }

    const passwordHash = await this.hasher.hash(password);

    try {
      return await this.persistAccount(email, passwordHash);
    } catch (error: unknown) {
      // Lost the race against a concurrent registration of the same email.
      if (error instanceof UserEmailTakenError) {
        throw new EmailTakenError();
      }
      throw error;
    }
  }

  @Transactional()
  private async persistAccount(
    email: string,
    passwordHash: string,
  ): Promise<CreatedAccount> {
    const needsConfirmation = this.config.confirmationEnabled;
    const now = new Date();

    const user = await this.users.create({
      email,
      passwordHash,
      status: needsConfirmation ? UserStatus.Pending : UserStatus.Active,
      activatedAt: needsConfirmation ? null : now,
    });

    if (!needsConfirmation) {
      await this.roleAssigner?.assignUserRole(user.id);
      return { kind: 'active', user };
    }

    const method = this.config.method;
    const attemptId = randomUUID();
    const issued = this.secrets.issue(method, attemptId);

    await this.attempts.save(
      this.attempts.create({
        id: attemptId,
        userId: user.id,
        method,
        secretHash: issued.secretHash,
        expiresAt: addSeconds(now, CONFIRMATION_TTL_SECONDS),
        lastSentAt: now,
        failedAttempts: 0,
        consumedAt: null,
      }),
    );

    return { kind: 'pending', user, attemptId, method, plain: issued.plain };
  }

  private async finishRegistration(
    created: CreatedAccount,
  ): Promise<RegisterResult> {
    if (created.kind === 'active') {
      return {
        status: 201,
        body: {
          id: created.user.id,
          email: created.user.email,
          status: UserStatus.Active,
        },
      };
    }

    // The method the secret was issued for, not a fresh config read.
    const { method } = created;
    await this.delivery.send({
      userId: created.user.id,
      email: created.user.email,
      method,
      plain: created.plain,
    });

    return {
      status: 202,
      body: {
        confirmationRequired: true,
        method,
        attemptId: created.attemptId,
        expiresInSeconds: CONFIRMATION_TTL_SECONDS,
        resendAfterSeconds: RESEND_AFTER_SECONDS,
      },
    };
  }
}
