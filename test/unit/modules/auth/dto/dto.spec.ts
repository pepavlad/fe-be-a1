import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';

import { LoginMethod } from '@/modules/auth/auth.constants';
import { InvalidConfirmationError } from '@/modules/auth/auth.errors';
import {
  ConfirmLoginDto,
  toChallengeInput,
} from '@/modules/auth/dto/confirm-login.dto';
import { LoginDto } from '@/modules/auth/dto/login.dto';
import { ResendLoginDto } from '@/modules/auth/dto/resend-login.dto';

async function errorsFor<T extends object>(
  cls: new () => T,
  plain: unknown,
): Promise<number> {
  return (await validate(plainToInstance(cls, plain))).length;
}

const UUID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const SECRET = 'A'.repeat(43);
const TOKEN = `${UUID}.${SECRET}`;

describe('LoginDto', () => {
  it('accepts a valid body', async () => {
    expect(await errorsFor(LoginDto, { email: 'a@b.co', password: 'x' })).toBe(
      0,
    );
  });

  it('normalizes the email and leaves the password untouched', async () => {
    const dto = plainToInstance(LoginDto, {
      email: '  USER@Example.COM ',
      password: ' a b ',
    });

    expect(await validate(dto)).toHaveLength(0);
    expect(dto.email).toBe('user@example.com');
    expect(dto.password).toBe(' a b ');
  });

  it.each([
    ['empty body', {}],
    ['missing password', { email: 'a@b.co' }],
    ['missing email', { password: 'x' }],
    ['numeric email', { email: 1, password: 'x' }],
    ['array email', { email: ['a@b.co'], password: 'x' }],
    ['invalid email', { email: 'nope', password: 'x' }],
    ['too long email', { email: `${'a'.repeat(315)}@b.co`, password: 'x' }],
    ['numeric password', { email: 'a@b.co', password: 1 }],
    ['array password', { email: 'a@b.co', password: ['x'] }],
    ['empty password', { email: 'a@b.co', password: '' }],
  ])('rejects %s', async (_n, body) => {
    expect(await errorsFor(LoginDto, body)).toBeGreaterThan(0);
  });
});

describe('ConfirmLoginDto', () => {
  it.each([
    ['otp shape', { attemptId: UUID, code: '012345' }],
    ['token shape', { token: TOKEN }],
  ])('accepts the %s', async (_n, body) => {
    expect(await errorsFor(ConfirmLoginDto, body)).toBe(0);
  });

  it.each([
    ['non-uuid attemptId', { attemptId: 'x', code: '012345' }],
    ['5-digit code', { attemptId: UUID, code: '12345' }],
    ['7-digit code', { attemptId: UUID, code: '1234567' }],
    ['non-digit code', { attemptId: UUID, code: '12a456' }],
    ['numeric code', { attemptId: UUID, code: 123456 }],
    ['token with non-uuid prefix', { token: `${'-'.repeat(36)}.${SECRET}` }],
    ['token with short secret', { token: `${UUID}.${'A'.repeat(42)}` }],
    ['token with no dot', { token: `${UUID}${SECRET}` }],
    ['array token', { token: [TOKEN] }],
    ['both shapes', { attemptId: UUID, code: '012345', token: TOKEN }],
    ['token plus attemptId', { attemptId: UUID, token: TOKEN }],
    ['token plus code', { code: '012345', token: TOKEN }],
    ['attemptId alone', { attemptId: UUID }],
    ['code alone', { code: '012345' }],
    ['neither shape', {}],
    ['null attemptId', { attemptId: null, code: '012345' }],
    ['null code', { attemptId: UUID, code: null }],
    ['null token', { token: null }],
  ])('rejects %s', async (_n, body) => {
    expect(await errorsFor(ConfirmLoginDto, body)).toBeGreaterThan(0);
  });
});

describe('toChallengeInput', () => {
  it('maps the otp shape', () => {
    expect(
      toChallengeInput(
        plainToInstance(ConfirmLoginDto, { attemptId: UUID, code: '012345' }),
      ),
    ).toEqual({ attemptId: UUID, method: LoginMethod.Otp, secret: '012345' });
  });

  it('splits the token on the first dot', () => {
    expect(
      toChallengeInput(plainToInstance(ConfirmLoginDto, { token: TOKEN })),
    ).toEqual({
      attemptId: UUID,
      method: LoginMethod.MagicLink,
      secret: SECRET,
    });
  });

  it('refuses a token whose prefix is not a uuid', () => {
    expect(() =>
      toChallengeInput(
        plainToInstance(ConfirmLoginDto, { token: `not-a-uuid.${SECRET}` }),
      ),
    ).toThrow(InvalidConfirmationError);
  });
});

describe('ResendLoginDto', () => {
  it('accepts a v4 uuid', async () => {
    expect(await errorsFor(ResendLoginDto, { attemptId: UUID })).toBe(0);
  });

  it.each([
    ['non-uuid', { attemptId: 'x' }],
    ['missing', {}],
    ['number', { attemptId: 1 }],
  ])('rejects %s', async (_n, body) => {
    expect(await errorsFor(ResendLoginDto, body)).toBeGreaterThan(0);
  });
});
