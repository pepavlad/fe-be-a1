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
import type { SessionRejectReason, TokenPair } from './auth.types';

const MS_PER_SECOND = 1000;

const SIGNATURE_MESSAGES = new Set([
  'invalid signature',
  'jwt signature is required',
  'invalid algorithm',
]);

/** jsonwebtoken: a wrong-typed `exp` / `nbf`. */
const INVALID_TIME_CLAIM = /^invalid (exp|nbf) value$/;

function rejectReason(error: unknown): SessionRejectReason {
  if (error instanceof jwt.TokenExpiredError) return 'expired';
  if (error instanceof jwt.NotBeforeError) return 'claims';
  if (error instanceof jwt.JsonWebTokenError) {
    if (SIGNATURE_MESSAGES.has(error.message)) return 'signature';
    if (
      error.message.startsWith('jwt audience invalid') ||
      error.message.startsWith('jwt issuer invalid')
    ) {
      return 'claims';
    }
    if (INVALID_TIME_CLAIM.test(error.message)) return 'claims';
  }
  return 'malformed';
}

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

  /** Returns `sub`; every failure is an InvalidSessionError with the same body and an internal reason. */
  verify(kind: TokenUse, token: string | undefined): string {
    if (typeof token !== 'string' || token === '') {
      throw new InvalidSessionError('missing');
    }

    let payload: jwt.JwtPayload;
    try {
      const decoded = jwt.verify(token, this.secret(kind), {
        algorithms: ['HS256'],
        issuer: this.config.issuer,
        audience: this.config.audience,
        clockTolerance: CLOCK_TOLERANCE_SECONDS,
      });
      if (typeof decoded === 'string') {
        throw new InvalidSessionError('malformed');
      }
      payload = decoded;
    } catch (error) {
      if (error instanceof InvalidSessionError) throw error;
      throw new InvalidSessionError(rejectReason(error));
    }

    if (payload.token_use !== kind) throw new InvalidSessionError('token_use');
    const nowSeconds = Math.floor(Date.now() / MS_PER_SECOND);
    // jwt.verify checks exp only when present; a token without it would never expire.
    if (
      typeof payload.exp !== 'number' ||
      typeof payload.iat !== 'number' ||
      payload.iat > nowSeconds + CLOCK_TOLERANCE_SECONDS ||
      typeof payload.sub !== 'string' ||
      payload.sub === ''
    ) {
      throw new InvalidSessionError('claims');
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
