import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';

import { ConfirmLinkDto } from '@/modules/registration/dto/confirm-link.dto';
import { ConfirmOtpDto } from '@/modules/registration/dto/confirm-otp.dto';
import { RegisterDto } from '@/modules/registration/dto/register.dto';
import { ResendDto } from '@/modules/registration/dto/resend.dto';

async function errorsFor<T extends object>(
  cls: new () => T,
  plain: unknown,
): Promise<number> {
  const instance = plainToInstance(cls, plain);
  return (await validate(instance)).length;
}

const VALID_UUID = '3f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b11';
const VALID_TOKEN = 'A'.repeat(43);

describe('RegisterDto', () => {
  it('accepts a valid body', async () => {
    expect(
      await errorsFor(RegisterDto, {
        email: 'user@example.com',
        password: 'abcdefg1',
      }),
    ).toBe(0);
  });

  it('normalizes email before validating', async () => {
    const dto = plainToInstance(RegisterDto, {
      email: '  User@Example.COM ',
      password: 'abcdefg1',
    });

    expect(await validate(dto)).toHaveLength(0);
    expect(dto.email).toBe('user@example.com');
  });

  it('does not touch the password', () => {
    const dto = plainToInstance(RegisterDto, {
      email: 'user@example.com',
      password: ' abcdefg1 ',
    });

    expect(dto.password).toBe(' abcdefg1 ');
  });

  it.each([
    ['empty body', {}],
    ['numeric email', { email: 123, password: 'abcdefg1' }],
    ['array email', { email: ['a@b.co'], password: 'abcdefg1' }],
    ['invalid email', { email: 'not-an-email', password: 'abcdefg1' }],
    ['numeric password', { email: 'a@b.co', password: 12345678 }],
    ['array password', { email: 'a@b.co', password: [] }],
    ['password without digit', { email: 'a@b.co', password: 'abcdefgh' }],
    ['password too short', { email: 'a@b.co', password: 'abc123' }],
    [
      'password over 72 bytes',
      { email: 'a@b.co', password: 'a'.repeat(72) + '1' },
    ],
  ])('rejects %s', async (_name, body) => {
    expect(await errorsFor(RegisterDto, body)).toBeGreaterThan(0);
  });
});

describe('ConfirmOtpDto', () => {
  it('accepts attemptId + 6-digit code', async () => {
    expect(
      await errorsFor(ConfirmOtpDto, { attemptId: VALID_UUID, code: '012345' }),
    ).toBe(0);
  });

  it.each([
    ['5 digits', '12345'],
    ['7 digits', '1234567'],
    ['letters', '12345a'],
    ['number instead of string', 123456],
  ])('rejects code: %s', async (_name, code) => {
    expect(
      await errorsFor(ConfirmOtpDto, { attemptId: VALID_UUID, code }),
    ).toBeGreaterThan(0);
  });

  it('rejects non-uuid attemptId', async () => {
    expect(
      await errorsFor(ConfirmOtpDto, { attemptId: 'abc', code: '123456' }),
    ).toBeGreaterThan(0);
  });
});

describe('ConfirmLinkDto', () => {
  it('accepts a 43-char base64url token', async () => {
    expect(await errorsFor(ConfirmLinkDto, { token: VALID_TOKEN })).toBe(0);
  });

  it.each([
    ['too short', 'A'.repeat(42)],
    ['too long', 'A'.repeat(44)],
    ['bad charset', 'A'.repeat(42) + '+'],
    ['array', [VALID_TOKEN]],
    ['missing', undefined],
  ])('rejects token: %s', async (_name, token) => {
    expect(await errorsFor(ConfirmLinkDto, { token })).toBeGreaterThan(0);
  });
});

describe('ResendDto', () => {
  it('normalizes and accepts email', async () => {
    const dto = plainToInstance(ResendDto, { email: ' P@X.io ' });

    expect(await validate(dto)).toHaveLength(0);
    expect(dto.email).toBe('p@x.io');
  });

  it.each([[{}], [{ email: 1 }], [{ email: 'nope' }]])(
    'rejects %j',
    async (body) => {
      expect(await errorsFor(ResendDto, body)).toBeGreaterThan(0);
    },
  );
});
