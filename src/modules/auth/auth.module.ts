import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { ThrottlerModule } from '@/core/throttler/throttler.module';
import { MailModule } from '@/modules/mail/mail.module';
import { UsersModule } from '@/modules/users/users.module';

import { AuthConfig } from './auth.config';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { LoginAttempt } from './entities/login-attempt.entity';
import { AccessTokenGuard } from './guards/access-token.guard';
import { CsrfGuard } from './guards/csrf.guard';
import { LoginChallengeService } from './login-challenge.service';
import { TokenService } from './token.service';

/**
 * Public API: `AccessTokenGuard` (with `CurrentUserId`, imported from its file)
 * protects routes in other modules; `CsrfGuard` goes before it on state-changing
 * routes. `AuthService` and `AuthConfig` are exported only because the guards
 * depend on them.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([LoginAttempt]),
    UsersModule,
    MailModule,
    ThrottlerModule,
  ],
  controllers: [AuthController],
  providers: [
    AuthConfig,
    AuthService,
    LoginChallengeService,
    TokenService,
    AccessTokenGuard,
    CsrfGuard,
  ],
  exports: [AccessTokenGuard, CsrfGuard, AuthService, AuthConfig],
})
export class AuthModule {}
