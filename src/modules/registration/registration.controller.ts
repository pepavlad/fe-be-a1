import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { SkipThrottle, ThrottlerGuard } from '@nestjs/throttler';
import type { FastifyReply } from 'fastify';

import { Public } from '@/core/access/public.decorator';

import { ConfirmationService } from './confirmation.service';
import { ConfirmLinkDto } from './dto/confirm-link.dto';
import { ConfirmOtpDto } from './dto/confirm-otp.dto';
import { RegisterDto } from './dto/register.dto';
import { ResendDto } from './dto/resend.dto';
import { RegistrationValidationFilter } from './filters/registration-validation.filter';
import { ResendTooSoonError } from './registration.errors';
import { RegistrationService } from './registration.service';
import {
  ActivatedUserBody,
  ConfirmationRequiredBody,
} from './registration.types';

/** Only the named "registration" throttler (see core/throttler) applies to guarded routes. */
const REGISTRATION_ONLY = { default: true, auth: true };

@Public()
@Controller('registration')
export class RegistrationController {
  constructor(
    private readonly registration: RegistrationService,
    private readonly confirmation: ConfirmationService,
  ) {}

  @Post()
  @UseGuards(ThrottlerGuard)
  @SkipThrottle(REGISTRATION_ONLY)
  @UseFilters(RegistrationValidationFilter)
  async register(
    @Body() dto: RegisterDto,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<ActivatedUserBody | ConfirmationRequiredBody> {
    const result = await this.registration.register(dto);
    void reply.status(result.status);

    return result.body;
  }

  @Post('confirm/otp')
  @HttpCode(HttpStatus.OK)
  confirmOtp(@Body() dto: ConfirmOtpDto): Promise<ActivatedUserBody> {
    return this.confirmation.confirmOtp(dto);
  }

  @Post('confirm/link')
  @HttpCode(HttpStatus.OK)
  confirmLink(@Body() dto: ConfirmLinkDto): Promise<ActivatedUserBody> {
    return this.confirmation.confirmLink(dto);
  }

  @Post('resend')
  @HttpCode(HttpStatus.ACCEPTED)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle(REGISTRATION_ONLY)
  async resend(
    @Body() dto: ResendDto,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<ConfirmationRequiredBody> {
    try {
      return await this.confirmation.resend(dto);
    } catch (error: unknown) {
      if (error instanceof ResendTooSoonError) {
        void reply.header('Retry-After', String(error.retryAfterSeconds));
      }
      throw error;
    }
  }
}
