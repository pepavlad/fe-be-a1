import type { FastifyReply } from 'fastify';

import {
  clearAuthCookies,
  setAuthCookies,
} from '@/modules/auth/utils/auth-cookies';

function fakeReply() {
  const calls: [string, string, Record<string, unknown>][] = [];
  const reply = {
    setCookie: (n: string, v: string, o: Record<string, unknown>) => {
      calls.push([n, v, o]);
      return reply;
    },
  } as unknown as FastifyReply;
  return { reply, calls };
}

const pair = { accessToken: 'a.b.c', refreshToken: 'd.e.f' };

describe('auth cookies', () => {
  it('sets strict cookies', () => {
    const { reply, calls } = fakeReply();
    setAuthCookies(reply, pair, false);
    expect(calls).toEqual([
      [
        'access_token',
        'a.b.c',
        {
          httpOnly: true,
          secure: true,
          sameSite: 'strict',
          path: '/',
          maxAge: 900,
        },
      ],
      [
        'refresh_token',
        'd.e.f',
        {
          httpOnly: true,
          secure: true,
          sameSite: 'strict',
          path: '/auth/refresh',
          maxAge: 2592000,
        },
      ],
    ]);
    for (const c of calls) expect(c[2]).not.toHaveProperty('domain');
  });

  it('uses SameSite=None cross-site', () => {
    const { reply, calls } = fakeReply();
    setAuthCookies(reply, pair, true);
    expect(calls.map((c) => c[2].sameSite)).toEqual(['none', 'none']);
    expect(calls.every((c) => c[2].secure === true)).toBe(true);
  });

  it('clears both cookies with same attributes', () => {
    const { reply, calls } = fakeReply();
    clearAuthCookies(reply, false);
    expect(calls).toEqual([
      [
        'access_token',
        '',
        {
          httpOnly: true,
          secure: true,
          sameSite: 'strict',
          path: '/',
          maxAge: 0,
        },
      ],
      [
        'refresh_token',
        '',
        {
          httpOnly: true,
          secure: true,
          sameSite: 'strict',
          path: '/auth/refresh',
          maxAge: 0,
        },
      ],
    ]);
  });

  it('clears with SameSite=None cross-site', () => {
    const { reply, calls } = fakeReply();
    clearAuthCookies(reply, true);
    expect(calls.map((c) => c[2].sameSite)).toEqual(['none', 'none']);
  });
});
