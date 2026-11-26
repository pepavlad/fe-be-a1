import { Injectable } from '@nestjs/common';

import {
  hmacSha256Hex,
  randomBase64Url,
  randomDigits,
  safeEqualHex,
} from '@/core/crypto/secrets';

import { RegistrationConfig } from './registration.config';
import {
  ConfirmationMethod,
  LINK_TOKEN_BYTES,
  OTP_LENGTH,
} from './registration.constants';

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
    return randomDigits(OTP_LENGTH);
  }

  generateLinkToken(): string {
    return randomBase64Url(LINK_TOKEN_BYTES);
  }

  /** The attempt id is mixed in so an OTP hash is only valid for its own attempt. */
  hashOtp(attemptId: string, code: string): string {
    return this.hmac(`${attemptId}:${code}`);
  }

  hashLinkToken(token: string): string {
    return this.hmac(token);
  }

  matches(expectedHex: string, actualHex: string): boolean {
    return safeEqualHex(expectedHex, actualHex);
  }

  private hmac(value: string): string {
    return hmacSha256Hex(this.config.hmacSecret, value);
  }
}
