import { createHmac } from 'node:crypto';

import * as jwt from 'jsonwebtoken';

import {
  InvalidSessionError,
  ServiceUnavailableError,
} from '@/modules/auth/auth.errors';
import type { AuthConfig } from '@/modules/auth/auth.config';
import { TokenService } from '@/modules/auth/token.service';

jest.mock('jsonwebtoken', () => {
  const actual =
    jest.requireActual<typeof import('jsonwebtoken')>('jsonwebtoken');
  return { ...actual, sign: jest.fn(actual.sign) };
});

const ACCESS = 'a'.repeat(40);
const REFRESH = 'r'.repeat(40);
const ISS = 'iss';
const AUD = 'aud';

const config = {
  accessSecret: ACCESS,
  refreshSecret: REFRESH,
  issuer: ISS,
  audience: AUD,
} as AuthConfig;

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');

describe('TokenService', () => {
  let service: TokenService;
  const NOW = new Date('2026-01-01T00:00:00Z');
  const nowSec = Math.floor(NOW.getTime() / 1000);

  beforeEach(() => {
    service = new TokenService(config);
  });
  afterEach(() => {
    jest.useRealTimers();
    jest.restoreAllMocks();
  });

  function sign(payload: object, opts: jwt.SignOptions = {}, secret = ACCESS) {
    return jwt.sign(payload, secret, {
      algorithm: 'HS256',
      issuer: ISS,
      audience: AUD,
      subject: 'u1',
      ...opts,
    });
  }

  it('issues pair with exact claims and lifetimes', () => {
    const pair = service.issuePair('u1', NOW);
    const a = jwt.decode(pair.accessToken, { complete: true })!;
    const r = jwt.decode(pair.refreshToken, { complete: true })!;
    const ap = a.payload as jwt.JwtPayload;
    const rp = r.payload as jwt.JwtPayload;
    expect(Object.keys(ap).sort()).toEqual([
      'aud',
      'exp',
      'iat',
      'iss',
      'sub',
      'token_use',
    ]);
    expect(Object.keys(rp).sort()).toEqual([
      'aud',
      'exp',
      'iat',
      'iss',
      'sub',
      'token_use',
    ]);
    expect(ap.iat).toBe(nowSec);
    expect(rp.iat).toBe(nowSec);
    expect(ap.exp! - ap.iat!).toBe(900);
    expect(rp.exp! - rp.iat!).toBe(2592000);
    expect(ap.token_use).toBe('access');
    expect(rp.token_use).toBe('refresh');
    expect(a.header.alg).toBe('HS256');
    expect(r.header.alg).toBe('HS256');
  });

  it('verifies each token with its own secret and returns sub', () => {
    const pair = service.issuePair('u1');
    expect(service.verify('access', pair.accessToken)).toBe('u1');
    expect(service.verify('refresh', pair.refreshToken)).toBe('u1');
    expect(() => service.verify('refresh', pair.accessToken)).toThrow(
      InvalidSessionError,
    );
    expect(() => service.verify('access', pair.refreshToken)).toThrow(
      InvalidSessionError,
    );
  });

  it('rejects right secret but wrong token_use', () => {
    const t = sign({ token_use: 'refresh' }, { expiresIn: 900 });
    expect(() => service.verify('access', t)).toThrow(InvalidSessionError);
  });

  it('rejects alg none', () => {
    const t = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({
      sub: 'u1',
      iss: ISS,
      aud: AUD,
      token_use: 'access',
      iat: nowSec,
      exp: nowSec + 900,
    })}.`;
    expect(() => service.verify('access', t)).toThrow(InvalidSessionError);
  });

  it('rejects non-HS256 algorithms even with the right secret', () => {
    const t = sign(
      { token_use: 'access' },
      { algorithm: 'HS512', expiresIn: 900 },
    );
    expect(() => service.verify('access', t)).toThrow(InvalidSessionError);
  });

  it('rejects wrong iss and aud', () => {
    expect(() =>
      service.verify(
        'access',
        sign({ token_use: 'access' }, { issuer: 'x', expiresIn: 900 }),
      ),
    ).toThrow(InvalidSessionError);
    expect(() =>
      service.verify(
        'access',
        sign({ token_use: 'access' }, { audience: 'x', expiresIn: 900 }),
      ),
    ).toThrow(InvalidSessionError);
  });

  it('applies 30s clock tolerance to exp', () => {
    jest.useFakeTimers().setSystemTime(NOW);
    const mk = (agoSec: number) =>
      sign({ token_use: 'access', iat: nowSec - 1000, exp: nowSec - agoSec });
    expect(service.verify('access', mk(29))).toBe('u1');
    expect(() => service.verify('access', mk(31))).toThrow(InvalidSessionError);
  });

  it('applies 30s tolerance to future iat', () => {
    jest.useFakeTimers().setSystemTime(NOW);
    const mk = (ahead: number) =>
      sign({ token_use: 'access', iat: nowSec + ahead, exp: nowSec + 1000 });
    expect(service.verify('access', mk(29))).toBe('u1');
    expect(() => service.verify('access', mk(31))).toThrow(InvalidSessionError);
  });

  it('rejects missing iat', () => {
    const t = sign(
      { token_use: 'access' },
      { expiresIn: 900, noTimestamp: true },
    );
    expect(() => service.verify('access', t)).toThrow(InvalidSessionError);
  });

  it('rejects a token without exp, even with the right secret', () => {
    const t = sign({ token_use: 'access' });
    expect(jwt.decode(t)).not.toHaveProperty('exp');
    expect(() => service.verify('access', t)).toThrow(InvalidSessionError);
  });

  it('rejects empty and missing sub', () => {
    const raw = (payload: object) =>
      jwt.sign({ token_use: 'access', ...payload }, ACCESS, {
        algorithm: 'HS256',
        issuer: ISS,
        audience: AUD,
        expiresIn: 900,
      });
    expect(() => service.verify('access', raw({ sub: '' }))).toThrow(
      InvalidSessionError,
    );
    expect(() => service.verify('access', raw({}))).toThrow(
      InvalidSessionError,
    );
  });

  describe('reasons', () => {
    const reasonOf = (fn: () => unknown) => {
      try {
        fn();
      } catch (e) {
        return (e as InvalidSessionError).reason;
      }
      throw new Error('expected throw');
    };
    const noneToken = `${b64({ alg: 'none', typ: 'JWT' })}.${b64({
      sub: 'u1',
      iss: ISS,
      aud: AUD,
      token_use: 'access',
      iat: nowSec,
      exp: nowSec + 900,
    })}.`;
    const raw = (payload: object, secret = ACCESS) =>
      jwt.sign({ token_use: 'access', ...payload }, secret, {
        algorithm: 'HS256',
        issuer: ISS,
        audience: AUD,
        expiresIn: 900,
      });
    const now = Math.floor(Date.now() / 1000);
    /** jwt.sign refuses a non-numeric exp / nbf, so the token is built by hand. */
    const handmade = (extra: object) => {
      const b64 = (o: object) =>
        Buffer.from(JSON.stringify(o)).toString('base64url');
      const body = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({
        sub: 'u1',
        iss: ISS,
        aud: AUD,
        token_use: 'access',
        iat: now,
        ...extra,
      })}`;
      const sig = createHmac('sha256', ACCESS).update(body).digest('base64url');
      return `${body}.${sig}`;
    };

    it.each([
      ['string exp', handmade({ exp: 'soon' }), 'claims'],
      ['string nbf', handmade({ exp: now + 900, nbf: 'soon' }), 'claims'],
      ['undefined', undefined, 'missing'],
      ['empty', '', 'missing'],
      ['garbage', 'abc', 'malformed'],
      [
        'refresh secret',
        sign({ token_use: 'access' }, { expiresIn: 900 }, REFRESH),
        'signature',
      ],
      ['alg none', noneToken, 'signature'],
      [
        'expired',
        sign({ token_use: 'access', iat: now - 2000, exp: now - 1000 }),
        'expired',
      ],
      [
        'wrong aud',
        sign({ token_use: 'access' }, { audience: 'x', expiresIn: 900 }),
        'claims',
      ],
      [
        'wrong iss',
        sign({ token_use: 'access' }, { issuer: 'x', expiresIn: 900 }),
        'claims',
      ],
      [
        'future iat',
        sign({ token_use: 'access', iat: now + 1000, exp: now + 2000 }),
        'claims',
      ],
      ['empty sub', raw({ sub: '' }), 'claims'],
      [
        'token_use refresh',
        sign({ token_use: 'refresh' }, { expiresIn: 900 }),
        'token_use',
      ],
    ])('%s', (_name, token, reason) => {
      expect(reasonOf(() => service.verify('access', token))).toBe(reason);
    });
  });

  it('rejects undefined and garbage', () => {
    expect(() => service.verify('access', undefined)).toThrow(
      InvalidSessionError,
    );
    expect(() => service.verify('access', 'garbage')).toThrow(
      InvalidSessionError,
    );
  });

  it('issuePair fails whole when 2nd sign throws', () => {
    const mocked = jwt.sign as unknown as jest.Mock;
    mocked.mockImplementationOnce(
      jest.requireActual<typeof import('jsonwebtoken')>('jsonwebtoken').sign,
    );
    mocked.mockImplementationOnce(() => {
      throw new Error('boom');
    });
    expect(() => service.issuePair('u1')).toThrow(ServiceUnavailableError);
  });
});
