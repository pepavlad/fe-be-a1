import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { ThrottlerModule } from '@/core/throttler/throttler.module';
import { MailModule } from '@/modules/mail/mail.module';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { UserRolesService } from '@/modules/rbac/user-roles.service';
import { UsersModule } from '@/modules/users/users.module';

import { ConfirmationDeliveryService } from './confirmation-delivery.service';
import { ConfirmationSecretsService } from './confirmation-secrets.service';
import { ConfirmationService } from './confirmation.service';
import { RegistrationAttempt } from './entities/registration-attempt.entity';
import { ROLE_ASSIGNER } from './interfaces/role-assigner.interface';
import { RegistrationAuditService } from './registration-audit.service';
import { RegistrationConfig } from './registration.config';
import { RegistrationController } from './registration.controller';
import { RegistrationService } from './registration.service';

/** ROLE_ASSIGNER is RBAC's `UserRolesService`; see "Connecting RBAC" in README.MD. */
@Module({
  imports: [
    TypeOrmModule.forFeature([RegistrationAttempt]),
    UsersModule,
    MailModule,
    ThrottlerModule,
    RbacModule,
  ],
  controllers: [RegistrationController],
  providers: [
    RegistrationService,
    ConfirmationService,
    ConfirmationDeliveryService,
    ConfirmationSecretsService,
    RegistrationConfig,
    RegistrationAuditService,
    { provide: ROLE_ASSIGNER, useExisting: UserRolesService },
  ],
})
export class RegistrationModule {}
