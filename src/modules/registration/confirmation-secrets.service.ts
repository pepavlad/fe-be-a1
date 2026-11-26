import { Injectable } from '@nestjs/common';
import * as crypto from 'crypto';

import { RegistrationConfig } from './registration.config';
import {
  ConfirmationMethod,
  LINK_TOKEN_BYTES,
  OTP_LENGTH,
} from './registration.constants';

const OTP_UPPER_BOUND = 10 ** OTP_LENGTH;

export interface IssuedSecret {
  /** What the database keeps. */
  secretHash: string;
  /** What goes into the email and nowhere else. */
  plain: string;
}

@Injectable()
export class ConfirmationSecretsService {
  constructor(private readonly config: RegistrationConfig) {}

  /** Creates a fresh secret of the given method for an attempt. */
  issue(method: ConfirmationMethod, attemptId: string): IssuedSecret {
    if (method === ConfirmationMethod.Otp) {
      const plain = this.generateOtp();
      return { plain, secretHash: this.hashOtp(attemptId, plain) };
    }

    const plain = this.generateLinkToken();
    return { plain, secretHash: this.hashLinkToken(plain) };
  }

  generateOtp(): string {
    return crypto
      .randomInt(0, OTP_UPPER_BOUND)
      .toString()
      .padStart(OTP_LENGTH, '0');
  }

  generateLinkToken(): string {
    return crypto.randomBytes(LINK_TOKEN_BYTES).toString('base64url');
  }

  /** The attempt id is mixed in so an OTP hash is only valid for its own attempt. */
  hashOtp(attemptId: string, code: string): string {
    return this.hmac(`${attemptId}:${code}`);
  }

  hashLinkToken(token: string): string {
    return this.hmac(token);
  }

  matches(expectedHex: string, actualHex: string): boolean {
    const expected = Buffer.from(expectedHex);
    const actual = Buffer.from(actualHex);

    return (
      expected.length === actual.length &&
      crypto.timingSafeEqual(expected, actual)
    );
  }

  private hmac(value: string): string {
    return crypto
      .createHmac('sha256', this.config.hmacSecret)
      .update(value)
      .digest('hex');
  }
}
