import { Injectable } from '@nestjs/common';
import * as jwt from 'jsonwebtoken';

import { AuthConfig } from './auth.config';
import {
  ACCESS_TTL_SECONDS,
  CLOCK_TOLERANCE_SECONDS,
  REFRESH_TTL_SECONDS,
  type TokenUse,
} from './auth.constants';
import { InvalidSessionError, ServiceUnavailableError } from './auth.errors';
import type { TokenPair } from './auth.types';

const MS_PER_SECOND = 1000;

@Injectable()
export class TokenService {
  constructor(private readonly config: AuthConfig) {}

  /** Both tokens share one `iat`; any signing failure yields no pair at all. */
  issuePair(userId: string, now: Date = new Date()): TokenPair {
    try {
      const iat = Math.floor(now.getTime() / MS_PER_SECOND);
      return {
        accessToken: this.sign('access', userId, iat),
        refreshToken: this.sign('refresh', userId, iat),
      };
    } catch {
      throw new ServiceUnavailableError();
    }
  }

  /** Returns `sub`; every failure is the same InvalidSessionError. */
  verify(kind: TokenUse, token: string | undefined): string {
    if (typeof token !== 'string' || token === '') {
      throw new InvalidSessionError();
    }

    let payload: jwt.JwtPayload;
    try {
      const decoded = jwt.verify(token, this.secret(kind), {
        algorithms: ['HS256'],
        issuer: this.config.issuer,
        audience: this.config.audience,
        clockTolerance: CLOCK_TOLERANCE_SECONDS,
      });
      if (typeof decoded === 'string') throw new InvalidSessionError();
      payload = decoded;
    } catch {
      throw new InvalidSessionError();
    }

    const nowSeconds = Math.floor(Date.now() / MS_PER_SECOND);
    // jwt.verify checks exp only when present; a token without it would never expire.
    if (
      typeof payload.exp !== 'number' ||
      typeof payload.iat !== 'number' ||
      payload.iat > nowSeconds + CLOCK_TOLERANCE_SECONDS ||
      payload.token_use !== kind ||
      typeof payload.sub !== 'string' ||
      payload.sub === ''
    ) {
      throw new InvalidSessionError();
    }

    return payload.sub;
  }

  private secret(kind: TokenUse): string {
    return kind === 'access'
      ? this.config.accessSecret
      : this.config.refreshSecret;
  }

  private sign(kind: TokenUse, userId: string, iat: number): string {
    return jwt.sign({ token_use: kind, iat }, this.secret(kind), {
      algorithm: 'HS256',
      subject: userId,
      issuer: this.config.issuer,
      audience: this.config.audience,
      expiresIn: kind === 'access' ? ACCESS_TTL_SECONDS : REFRESH_TTL_SECONDS,
    });
  }
}
