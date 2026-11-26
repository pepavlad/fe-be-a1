import { Injectable } from '@nestjs/common';

import { ConfigService } from '@/core/config/config.service';

import { LoginMethod } from './auth.constants';

/**
 * Typed view of the auth settings. Getters are lazy (no caching) so e2e tests
 * can override `ConfigService.get` per test, same as RegistrationConfig.
 */
@Injectable()
export class AuthConfig {
  constructor(private readonly config: ConfigService) {}

  get confirmationEnabled(): boolean {
    return (
      String(this.config.get('LOGIN_EMAIL_CONFIRMATION_ENABLED')) === 'true'
    );
  }

  get method(): LoginMethod {
    return this.config.get('LOGIN_EMAIL_CONFIRMATION_METHOD') as LoginMethod;
  }

  get hmacKey(): string {
    return this.config.get('LOGIN_CHALLENGE_HMAC_KEY');
  }

  get accessSecret(): string {
    return this.config.get('JWT_ACCESS_SECRET');
  }

  get refreshSecret(): string {
    return this.config.get('JWT_REFRESH_SECRET');
  }

  get issuer(): string {
    return this.config.get('JWT_ISSUER');
  }

  get audience(): string {
    return this.config.get('JWT_AUDIENCE');
  }

  get linkBaseUrl(): string {
    return this.config.get('LOGIN_LINK_BASE_URL');
  }

  get crossSiteCookies(): boolean {
    return String(this.config.get('AUTH_COOKIE_CROSS_SITE')) === 'true';
  }

  /** Empty value means "same origin only" and is exposed as null. */
  get frontendOrigin(): string | null {
    return this.config.get('FRONTEND_ORIGIN') || null;
  }
}
