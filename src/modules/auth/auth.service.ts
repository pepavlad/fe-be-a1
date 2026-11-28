import { Injectable } from '@nestjs/common';

import { UsersService } from '@/modules/users/users.service';
import { UserStatus } from '@/modules/users/users.types';

import { AuthConfig } from './auth.config';
import type { TokenUse } from './auth.constants';
import { InvalidCredentialsError, InvalidSessionError } from './auth.errors';
import type { LoginResult, TokenPair } from './auth.types';
import { LoginChallengeService } from './login-challenge.service';
import { TokenService } from './token.service';

@Injectable()
export class AuthService {
  constructor(
    private readonly users: UsersService,
    private readonly tokens: TokenService,
    private readonly challenge: LoginChallengeService,
    private readonly config: AuthConfig,
  ) {}

  /** `email` is already normalized by the DTO. Every failure is the same 401. */
  async login(email: string, password: string): Promise<LoginResult> {
    const user = await this.users.verifyCredentials(email, password);
    if (!user || user.status !== UserStatus.Active) {
      throw new InvalidCredentialsError();
    }
    if (this.config.confirmationEnabled) {
      return { kind: 'challenge', body: await this.challenge.start(user) };
    }
    return { kind: 'tokens', tokens: this.tokens.issuePair(user.id) };
  }

  /** Stateless: the old refresh token stays valid until its `exp`. */
  async refresh(refreshToken: string | undefined): Promise<TokenPair> {
    const userId = await this.activeUserId('refresh', refreshToken);
    return this.tokens.issuePair(userId);
  }

  /** Returns the verified user id for AccessTokenGuard. */
  authenticateAccess(accessToken: string | undefined): Promise<string> {
    return this.activeUserId('access', accessToken);
  }

  /** Verify, then the user must still exist and be active. DB errors propagate. */
  private async activeUserId(
    kind: TokenUse,
    token: string | undefined,
  ): Promise<string> {
    const sub = this.tokens.verify(kind, token);
    const user = await this.users.findStatusById(sub);
    if (!user || user.status !== UserStatus.Active) {
      throw new InvalidSessionError('user_inactive');
    }
    return user.id;
  }
}
