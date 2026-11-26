import * as crypto from 'crypto';

import { ConfirmationMethod } from '@/modules/registration/registration.constants';
import { ConfirmationSecretsService } from '@/modules/registration/confirmation-secrets.service';

// randomInt is not redefinable via spyOn; wrap it but keep the real behaviour by default.
jest.mock('crypto', () => {
  const actual = jest.requireActual<typeof import('crypto')>('crypto');
  return { ...actual, randomInt: jest.fn(actual.randomInt) };
});

const SECRET = 's'.repeat(32);

function createSecrets(secret = SECRET): ConfirmationSecretsService {
  return new ConfirmationSecretsService({ hmacSecret: secret } as never);
}

describe('ConfirmationSecretsService', () => {
  const secrets = createSecrets();

  it('generateOtp always returns exactly 6 digits', () => {
    for (let i = 0; i < 1000; i++) {
      expect(secrets.generateOtp()).toMatch(/^\d{6}$/);
    }
  });

  it('generateOtp zero-pads small numbers', () => {
    (crypto.randomInt as jest.Mock).mockReturnValueOnce(42);

    expect(secrets.generateOtp()).toBe('000042');
  });

  it('generateLinkToken returns 43 base64url chars from 32 bytes', () => {
    const token = secrets.generateLinkToken();

    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(token, 'base64url')).toHaveLength(32);
  });

  it('generateLinkToken is unique per call', () => {
    expect(secrets.generateLinkToken()).not.toBe(secrets.generateLinkToken());
  });

  it('hashOtp binds the code to the attempt id', () => {
    expect(secrets.hashOtp('attempt-1', '123456')).not.toBe(
      secrets.hashOtp('attempt-2', '123456'),
    );
    expect(secrets.hashOtp('attempt-1', '123456')).toBe(
      secrets.hashOtp('attempt-1', '123456'),
    );
  });

  it('hashes depend on the server secret', () => {
    const other = createSecrets('t'.repeat(32));

    expect(other.hashLinkToken('tok')).not.toBe(secrets.hashLinkToken('tok'));
    expect(other.hashOtp('a', '123456')).not.toBe(
      secrets.hashOtp('a', '123456'),
    );
  });

  it('hashes are hex sha256 and never contain the secret input', () => {
    const hash = secrets.hashLinkToken('plain-token');

    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toContain('plain-token');
  });

  it('matches compares in a length-safe way', () => {
    const hash = secrets.hashLinkToken('tok');

    expect(secrets.matches(hash, hash)).toBe(true);
    expect(secrets.matches(hash, secrets.hashLinkToken('other'))).toBe(false);
    expect(secrets.matches(hash, 'short')).toBe(false);
  });

  describe('issue', () => {
    it('otp: a 6-digit plain code and its attempt-bound hash', () => {
      const issued = secrets.issue(ConfirmationMethod.Otp, 'attempt-1');

      expect(issued.plain).toMatch(/^\d{6}$/);
      expect(issued.secretHash).toBe(
        secrets.hashOtp('attempt-1', issued.plain),
      );
      expect(issued.secretHash).not.toContain(issued.plain);
    });

    it('magic_link: a 43-char token and the hash of that token', () => {
      const issued = secrets.issue(ConfirmationMethod.MagicLink, 'attempt-1');

      expect(issued.plain).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(issued.secretHash).toBe(secrets.hashLinkToken(issued.plain));
    });
  });
});
