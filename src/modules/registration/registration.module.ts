import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { ThrottlerModule } from '@/core/throttler/throttler.module';
import { MailModule } from '@/modules/mail/mail.module';
import { UsersModule } from '@/modules/users/users.module';

import { ConfirmationDeliveryService } from './confirmation-delivery.service';
import { ConfirmationSecretsService } from './confirmation-secrets.service';
import { ConfirmationService } from './confirmation.service';
import { RegistrationAttempt } from './entities/registration-attempt.entity';
import { RegistrationAuditService } from './registration-audit.service';
import { RegistrationConfig } from './registration.config';
import { RegistrationController } from './registration.controller';
import { RegistrationService } from './registration.service';

/**
 * ROLE_ASSIGNER is intentionally not provided: RBAC is not connected yet.
 * See "Connecting RBAC" in README.MD for how to wire it.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([RegistrationAttempt]),
    UsersModule,
    MailModule,
    ThrottlerModule,
  ],
  controllers: [RegistrationController],
  providers: [
    RegistrationService,
    ConfirmationService,
    ConfirmationDeliveryService,
    ConfirmationSecretsService,
    RegistrationConfig,
    RegistrationAuditService,
  ],
})
export class RegistrationModule {}
