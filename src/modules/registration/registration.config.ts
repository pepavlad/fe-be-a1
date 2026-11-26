import { Injectable } from '@nestjs/common';

import { ConfigService } from '@/core/config/config.service';

import { ConfirmationMethod } from './registration.constants';

/**
 * Typed view of the registration settings, so parsing (`String(...) === 'true'`,
 * enum cast) lives in one place.
 *
 * Getters read lazily on purpose: ConfigService does not hot-reload, but the
 * e2e suite overrides `ConfigService.get` per test (e.g. to flip the flag), and
 * that only works if nobody caches the value.
 */
@Injectable()
export class RegistrationConfig {
  constructor(private readonly config: ConfigService) {}

  get confirmationEnabled(): boolean {
    return (
      String(this.config.get('REGISTRATION_CONFIRMATION_ENABLED')) === 'true'
    );
  }

  get method(): ConfirmationMethod {
    return this.config.get(
      'REGISTRATION_CONFIRMATION_METHOD',
    ) as ConfirmationMethod;
  }

  get linkBaseUrl(): string {
    return this.config.get('CONFIRMATION_LINK_BASE_URL');
  }

  get hmacSecret(): string {
    return this.config.get('CONFIRMATION_HMAC_SECRET');
  }
}
