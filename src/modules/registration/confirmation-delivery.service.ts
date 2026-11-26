import { Injectable, Logger } from '@nestjs/common';

import { MailService } from '@/modules/mail/mail.service';

import { RegistrationAuditService } from './registration-audit.service';
import { RegistrationConfig } from './registration.config';
import {
  CONFIRMATION_TTL_SECONDS,
  ConfirmationMethod,
} from './registration.constants';
import { MailUnavailableError } from './registration.errors';
import { magicLinkEmail, otpEmail } from './templates/confirmation-email';

export interface DeliveryTarget {
  userId: string;
  email: string;
  method: ConfirmationMethod;
  plain: string;
}

/** Delivers a confirmation secret by email and audits it. Shared by register and resend. */
@Injectable()
export class ConfirmationDeliveryService {
  private readonly logger = new Logger(ConfirmationDeliveryService.name);

  constructor(
    private readonly mail: MailService,
    private readonly config: RegistrationConfig,
    private readonly audit: RegistrationAuditService,
  ) {}

  /** Call after the transaction committed, so a rollback never leaves a delivered secret. */
  async send({ userId, email, method, plain }: DeliveryTarget): Promise<void> {
    const content =
      method === ConfirmationMethod.Otp
        ? otpEmail(plain, CONFIRMATION_TTL_SECONDS)
        : magicLinkEmail(this.buildLinkUrl(plain), CONFIRMATION_TTL_SECONDS);

    try {
      await this.mail.send({ to: email, ...content });
    } catch (error: unknown) {
      // Message only: the secret must never reach the log, and stacks may quote arguments.
      this.logger.error(
        `Confirmation email failed: ${error instanceof Error ? error.message : 'unknown error'}`,
      );
      this.audit.confirmationSendFailed({ userId, method });
      throw new MailUnavailableError();
    }

    this.audit.confirmationSent({ userId, method });
  }

  private buildLinkUrl(token: string): string {
    const url = new URL(this.config.linkBaseUrl);
    url.searchParams.set('token', token);

    return url.toString();
  }
}
