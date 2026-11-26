import type { FastifyReply } from 'fastify';

import {
  ACCESS_COOKIE,
  ACCESS_TTL_SECONDS,
  REFRESH_COOKIE,
  REFRESH_COOKIE_PATH,
  REFRESH_TTL_SECONDS,
} from '../auth.constants';
import type { TokenPair } from '../auth.types';

/** Never sets `domain`: cookies stay host-only. `secure` is unconditional. */
function options(crossSite: boolean, path: string, maxAge: number) {
  return {
    httpOnly: true,
    secure: true,
    sameSite: crossSite ? ('none' as const) : ('strict' as const),
    path,
    maxAge,
  };
}

export function setAuthCookies(
  reply: FastifyReply,
  pair: TokenPair,
  crossSite: boolean,
): void {
  reply.setCookie(
    ACCESS_COOKIE,
    pair.accessToken,
    options(crossSite, '/', ACCESS_TTL_SECONDS),
  );
  reply.setCookie(
    REFRESH_COOKIE,
    pair.refreshToken,
    options(crossSite, REFRESH_COOKIE_PATH, REFRESH_TTL_SECONDS),
  );
}

export function clearAuthCookies(
  reply: FastifyReply,
  crossSite: boolean,
): void {
  reply.setCookie(ACCESS_COOKIE, '', options(crossSite, '/', 0));
  reply.setCookie(
    REFRESH_COOKIE,
    '',
    options(crossSite, REFRESH_COOKIE_PATH, 0),
  );
}
