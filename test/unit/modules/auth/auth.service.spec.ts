import { HttpException } from '@nestjs/common';

import {
  InvalidCredentialsError,
  InvalidSessionError,
} from '@/modules/auth/auth.errors';
import { AuthService } from '@/modules/auth/auth.service';
import { UserStatus } from '@/modules/users/users.types';

const PAIR = { accessToken: 'a', refreshToken: 'r' };
const BODY = { confirmationRequired: true, attemptId: 'id' };

function setup(confirmationEnabled = false) {
  const users = {
    verifyCredentials: jest.fn(),
    findStatusById: jest.fn(),
  };
  const tokens = {
    issuePair: jest.fn().mockReturnValue(PAIR),
    verify: jest.fn().mockReturnValue('user-1'),
  };
  const challenge = { start: jest.fn().mockResolvedValue(BODY) };
  const config = { confirmationEnabled };
  const service = new AuthService(
    users as never,
    tokens as never,
    challenge as never,
    config as never,
  );
  return { service, users, tokens, challenge };
}

const user = (status: UserStatus) => ({
  id: 'user-1',
  email: 'a@example.com',
  status,
  activatedAt: null,
});

async function failure(promise: Promise<unknown>): Promise<HttpException> {
  try {
    await promise;
  } catch (e) {
    return e as HttpException;
  }
  throw new Error('expected rejection');
}

describe('AuthService.login', () => {
  const inactive = [
    UserStatus.Pending,
    UserStatus.Blocked,
    UserStatus.Deleting,
    UserStatus.Deleted,
  ];

  it('answers identically for unknown user, wrong password and every non-active status', async () => {
    const bodies: unknown[] = [];
    const s = setup();
    s.users.verifyCredentials.mockResolvedValueOnce(null);
    const unknown = await failure(s.service.login('a@example.com', 'x'));
    expect(unknown).toBeInstanceOf(InvalidCredentialsError);
    bodies.push((unknown as InvalidCredentialsError).getResponse());
    for (const status of inactive) {
      s.users.verifyCredentials.mockResolvedValueOnce(user(status));
      const e = await failure(s.service.login('a@example.com', 'x'));
      expect(e).toBeInstanceOf(InvalidCredentialsError);
      bodies.push((e as InvalidCredentialsError).getResponse());
    }
    for (const b of bodies) expect(b).toEqual(bodies[0]);
    expect(s.tokens.issuePair).not.toHaveBeenCalled();
    expect(s.challenge.start).not.toHaveBeenCalled();
  });

  it('returns tokens for an active user when confirmation is off', async () => {
    const s = setup(false);
    s.users.verifyCredentials.mockResolvedValue(user(UserStatus.Active));
    await expect(s.service.login('a@example.com', 'p')).resolves.toEqual({
      kind: 'tokens',
      tokens: PAIR,
    });
    expect(s.tokens.issuePair).toHaveBeenCalledWith('user-1');
    expect(s.challenge.start).not.toHaveBeenCalled();
  });

  it('starts a challenge when confirmation is on', async () => {
    const s = setup(true);
    const u = user(UserStatus.Active);
    s.users.verifyCredentials.mockResolvedValue(u);
    await expect(s.service.login('a@example.com', 'p')).resolves.toEqual({
      kind: 'challenge',
      body: BODY,
    });
    expect(s.challenge.start).toHaveBeenCalledWith(u);
    expect(s.tokens.issuePair).not.toHaveBeenCalled();
  });
});

describe.each([
  ['refresh', 'refresh'],
  ['authenticateAccess', 'access'],
] as const)('AuthService.%s', (method, kind) => {
  it('accepts an active user', async () => {
    const s = setup();
    s.users.findStatusById.mockResolvedValue(user(UserStatus.Active));
    const result = await s.service[method]('tok');
    expect(s.tokens.verify).toHaveBeenCalledWith(kind, 'tok');
    expect(s.users.findStatusById).toHaveBeenCalledWith('user-1');
    expect(result).toEqual(method === 'refresh' ? PAIR : 'user-1');
  });

  it('gives one identical body for bad signature, blocked and missing user', async () => {
    const s = setup();
    s.tokens.verify.mockImplementationOnce(() => {
      throw new InvalidSessionError('malformed');
    });
    const bad = await failure(s.service[method]('tok'));
    s.users.findStatusById.mockResolvedValueOnce(user(UserStatus.Blocked));
    const blocked = await failure(s.service[method]('tok'));
    s.users.findStatusById.mockResolvedValueOnce(null);
    const gone = await failure(s.service[method]('tok'));
    for (const e of [bad, blocked, gone]) {
      expect(e).toBeInstanceOf(InvalidSessionError);
    }
    const expected = (bad as InvalidSessionError).getResponse();
    expect((blocked as InvalidSessionError).getResponse()).toEqual(expected);
    expect((gone as InvalidSessionError).getResponse()).toEqual(expected);
    expect(blocked).not.toBe(gone);
    expect(s.tokens.issuePair).not.toHaveBeenCalled();
    expect((blocked as InvalidSessionError).reason).toBe('user_inactive');
    expect((gone as InvalidSessionError).reason).toBe('user_inactive');
  });

  it('lets a DB error propagate unchanged', async () => {
    const s = setup();
    const err = new Error('ECONNREFUSED');
    s.users.findStatusById.mockRejectedValue(err);
    await expect(s.service[method]('tok')).rejects.toBe(err);
  });
});
