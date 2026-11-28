import type {
  CHALLENGE_TTL_SECONDS,
  LoginMethod,
  RESEND_AFTER_SECONDS,
} from './auth.constants';

/** Internal reason for a 401; goes to the audit log, never into the response. */
export type SessionRejectReason =
  | 'missing'
  | 'malformed'
  | 'signature'
  | 'expired'
  | 'claims'
  | 'token_use'
  | 'user_inactive';

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
}

export interface ChallengeBody {
  confirmationRequired: true;
  method: LoginMethod;
  attemptId: string;
  expiresInSeconds: typeof CHALLENGE_TTL_SECONDS;
  resendAfterSeconds: typeof RESEND_AFTER_SECONDS;
}

export type ResendBody = Omit<ChallengeBody, 'confirmationRequired'>;

export interface ChallengeFailureBody {
  confirmationRequired: true;
  method: LoginMethod;
  attemptId: string;
  retryAfterSeconds: number;
}

export type LoginResult =
  | { kind: 'tokens'; tokens: TokenPair }
  | { kind: 'challenge'; body: ChallengeBody };

declare module 'fastify' {
  interface FastifyRequest {
    /** Set by AccessTokenGuard after the access token is verified. */
    userId?: string;
  }
}
