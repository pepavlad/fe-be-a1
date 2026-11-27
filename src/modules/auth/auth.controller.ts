import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { SkipThrottle, ThrottlerGuard } from '@nestjs/throttler';
import type { FastifyReply, FastifyRequest } from 'fastify';

import { Public } from '@/core/access/public.decorator';

import { AuthConfig } from './auth.config';
import { REFRESH_COOKIE } from './auth.constants';
import { AuthService } from './auth.service';
import type { ChallengeBody, ResendBody } from './auth.types';
import { ConfirmLoginDto, toChallengeInput } from './dto/confirm-login.dto';
import { LoginDto } from './dto/login.dto';
import { ResendLoginDto } from './dto/resend-login.dto';
import { AuthErrorsFilter } from './filters/auth-errors.filter';
import { CsrfGuard } from './guards/csrf.guard';
import { LoginChallengeService } from './login-challenge.service';
import { clearAuthCookies, setAuthCookies } from './utils/auth-cookies';

/** Only the named "auth" throttler (see core/throttler) applies to guarded routes. */
const AUTH_ONLY = { default: true, registration: true };

/** Tokens travel only in HttpOnly cookies: no response body ever carries one. */
@Public()
@Controller('auth')
@UseGuards(CsrfGuard)
@UseFilters(AuthErrorsFilter)
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly challenge: LoginChallengeService,
    private readonly config: AuthConfig,
  ) {}

  /** 204 + cookies, or 202 + challenge body when email confirmation is on. */
  @Post('login')
  @HttpCode(HttpStatus.NO_CONTENT)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle(AUTH_ONLY)
  async login(
    @Body() dto: LoginDto,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<ChallengeBody | undefined> {
    const result = await this.auth.login(dto.email, dto.password);
    if (result.kind === 'challenge') {
      void reply.status(HttpStatus.ACCEPTED);
      return result.body;
    }
    setAuthCookies(reply, result.tokens, this.config.crossSiteCookies);
    return undefined;
  }

  @Post('login/confirm')
  @HttpCode(HttpStatus.NO_CONTENT)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle(AUTH_ONLY)
  async confirm(
    @Body() dto: ConfirmLoginDto,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<void> {
    const pair = await this.challenge.confirm(toChallengeInput(dto));
    setAuthCookies(reply, pair, this.config.crossSiteCookies);
  }

  @Post('login/resend')
  @HttpCode(HttpStatus.ACCEPTED)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle(AUTH_ONLY)
  resend(@Body() dto: ResendLoginDto): Promise<ResendBody> {
    return this.challenge.resend(dto.attemptId);
  }

  /** Reads the refresh token from its cookie only; body and query are ignored. */
  @Post('refresh')
  @HttpCode(HttpStatus.NO_CONTENT)
  async refresh(
    @Req() req: FastifyRequest,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<void> {
    const pair = await this.auth.refresh(req.cookies?.[REFRESH_COOKIE]);
    setAuthCookies(reply, pair, this.config.crossSiteCookies);
  }

  /** Stateless: always 204, clears both cookies whatever was sent. */
  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  logout(@Res({ passthrough: true }) reply: FastifyReply): void {
    clearAuthCookies(reply, this.config.crossSiteCookies);
  }
}
