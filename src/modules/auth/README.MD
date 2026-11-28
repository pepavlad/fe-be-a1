# Auth

A user logs in with email + password. Depending on config the server answers with the session at once, or first asks for confirmation by an emailed code (OTP) or link (magic link). Sessions are a pair of JWTs in HttpOnly cookies. The module also protects routes of other modules (`AccessTokenGuard`).

## Endpoints

| Method | Path                  | Body                                  | Success                                                                                                                                           |
| ------ | --------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| POST   | `/auth/login`         | `{ email, password }`                 | `204` + both cookies (confirmation off) or `202 { confirmationRequired: true, method, attemptId, expiresInSeconds: 600, resendAfterSeconds: 60 }` |
| POST   | `/auth/login/confirm` | `{ attemptId, code }` xor `{ token }` | `204` + both cookies                                                                                                                              |
| POST   | `/auth/login/resend`  | `{ attemptId }`                       | `202 { method, attemptId, expiresInSeconds, resendAfterSeconds }`                                                                                 |
| POST   | `/auth/refresh`       | none (cookie only)                    | `204` + both cookies                                                                                                                              |
| POST   | `/auth/logout`        | none                                  | always `204`, both cookies cleared                                                                                                                |

Tokens, the OTP and the link secret are never in a response body, a JS-readable header or a URL query. The code and the link token only travel by email (the link is `<LOGIN_LINK_BASE_URL>#token=<attemptId>.<secret>`, in the fragment so it never reaches a server log); only an HMAC-SHA256 is stored.

`login`, `login/confirm` and `login/resend` are rate limited by the named `auth` throttler (`AUTH_THROTTLE_*`, default 10 per 60 s) **per route per IP**: each of the three routes has its own bucket, so one IP gets 10 logins, 10 confirms and 10 resends per 60 s. The throttler's 429 carries a `Retry-After-auth` header (the throttler's name is appended), while `resend_too_soon` sends a plain `Retry-After`. Guards run before pipes and the service, so the limit applies before any bcrypt work. `refresh` and `logout` are not throttled.

## Errors

Error bodies are `{ statusCode, code, message, ...extra }`.

| Status | `code`                      | When                                                                                                                                                            |
| ------ | --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | _(validation)_              | Nest's default body: bad email, empty password, malformed `attemptId`, confirm body with both or neither of `{attemptId, code}` / `{token}`                     |
| 400    | `invalid_confirmation`      | unknown / consumed / expired attempt or token, wrong code, body shape that does not match the attempt's method (no counter change)                              |
| 401    | `invalid_credentials`       | login and confirm/resend user check. Same code, text and shape for unknown email, wrong password, `pending`, `blocked`, `deleting`, `deleted`                   |
| 401    | `invalid_session`           | every access / refresh failure (missing cookie, bad signature, wrong `token_use`, expired, unknown or non-active user); the reason is never revealed            |
| 403    | `csrf_rejected`             | see CSRF below                                                                                                                                                  |
| 429    | `attempts_exhausted`        | the 5 code tries are used up                                                                                                                                    |
| 429    | `resend_too_soon`           | resend within 60 s, or a new login within 60 s of the user's latest attempt (even a consumed one); `Retry-After` and `retryAfterSeconds` say how long           |
| 429    | _(throttler)_               | per-IP rate limit; sent as Nest's default `{ statusCode, message }`                                                                                             |
| 503    | `mail_unavailable`          | the email could not be sent; the attempt stays and can be resent                                                                                                |
| 503    | `service_unavailable`       | any unexpected error (DB down, signing failure) in auth routes (login, confirm, resend, refresh, logout)                                                        |
| 503    | `authorization_unavailable` | `AccessTokenGuard` could not look the user up (DB down). Only on protected routes of other modules, never from `/auth/*`; the body says nothing about the cause |

**Codes differ from registration on purpose (for now).** Auth codes are lower_snake because the auth spec (§1.4) fixed them that way (`invalid_credentials`, `invalid_session`, `csrf_rejected`), and the rest follow it. Registration uses UPPER_SNAKE and answers an exhausted code as `400 ATTEMPTS_EXHAUSTED`, where auth answers `429 attempts_exhausted`. Neither is changed until the owner decides on one convention; a client must not assume they match.

Unexpected errors are never a 401: a DB outage during `refresh` is 503 `service_unavailable` and during a guarded request 503 `authorization_unavailable`, so a client does not drop a good session. Auth routes log only the error message, never the stack or the object; `AccessTokenGuard` logs `errorName` only (`auth.access_lookup_failed`).

**401 reasons are internal only.** The body is always `invalid_session` / `Invalid session`. The reason (`missing`, `malformed`, `signature`, `expired`, `claims`, `token_use`, `user_inactive`) goes only to the `access.session_rejected` log line (see the RBAC README); a client cannot tell them apart.

## Tokens and cookies

- JWT HS256 only. Access: 15 min (`900` s), signed with `JWT_ACCESS_SECRET`. Refresh: 30 days (`2592000` s), signed with `JWT_REFRESH_SECRET`. Claims are exactly `sub, iss, aud, iat, exp, token_use`; no `jti`, roles, email or other PII. The full JWT is never stored or logged.
- Verification: `algorithms: ['HS256']`, `iss`, `aud`, clock tolerance 30 s, numeric `exp` required (a token without one is rejected), `iat` not later than now + 30 s, non-empty string `sub`, `token_use` matching the cookie. Then the user must still exist and be `active` (so a user switched to `blocked` loses access at once, even with a valid token).
- `access_token`: `HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=900`. `refresh_token`: `HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh; Max-Age=2592000`. Never a `Domain`. `Max-Age` equals `exp - iat`. Logout sends the same cookies with an empty value and `Max-Age=0`.
- Refresh is stateless and reads only the cookie (body and query are ignored). It issues a new pair; the old refresh token stays valid until its `exp`.
- The three secrets (`JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `LOGIN_CHALLENGE_HMAC_KEY`) must be non-empty, at least 32 bytes and pairwise different, and registration's `CONFIRMATION_HMAC_SECRET` must differ from all three, or the app does not start. `.env.example` leaves them empty on purpose, so a copied example fails at startup. The app never generates a key. `JWT_ISSUER` / `JWT_AUDIENCE` are used identically to issue and verify.

## Rules worth knowing

- **Email** is trimmed and lowercased (`modules/users/utils/normalize-email.ts`, shared with registration). The password is not normalized.
- **Password** at login is any non-empty string, not trimmed. More than 72 UTF-8 bytes is answered as a wrong password (401, after a dummy bcrypt compare), because bcrypt would silently compare only the first 72 bytes.
- **The flag only affects new logins.** `LOGIN_EMAIL_CONFIRMATION_ENABLED` / `_METHOD` are read when an attempt is created. An existing attempt keeps its method and can still be confirmed or resent after the flag is switched off or the method changes.
- **OTP**: 6 digits, 5 tries; the 5th can still succeed, the 5th wrong one burns the attempt. **Magic link**: 32 random bytes (base64url, 43 chars), one-time; a wrong link token does not count as a try. TTL 600 s counted from `last_sent_at`; resend pause 60 s from `last_sent_at`. Secrets are compared in constant time.
- **One open attempt per user.** A new login replaces the open one. **Login pause:** a new challenge starts only 60 s after the `last_sent_at` of the user's latest attempt, whatever its `consumed_reason` (open, confirmed, replaced, exhausted, user inactive); otherwise 429 `resend_too_soon`. So 5 wrong codes cannot be followed at once by a fresh attempt with 5 more tries: per account, guessing is held to 5 codes per 60 s, on top of the per-IP throttle. The pause is checked once without a lock (so a login flood does not queue on the row lock) and again under the user row lock. Resend replaces the secret, restarts the TTL, zeroes the counter and keeps the `attemptId`; it also works on an expired attempt. A consumed attempt (confirmed, replaced, exhausted, user inactive) cannot be resent.
- **Locking.** Lock order is always the user row, then the attempt row, so parallel logins, confirms and resends serialize per user and parallel wrong codes cannot exceed 5 tries. The partial unique index on `login_attempts` (`consumed_reason IS NULL`) is only a backstop; the user row lock is the primary serialization. The attempt is committed before SMTP; mail is sent after the commit.
- **Resend / confirm for a non-active user** consumes the attempt as `user_inactive` and answers 401 `invalid_credentials`.
- `UserStatus` has `blocked`, `deleting`, `deleted` (column is `varchar(16)`, no migration). Nothing sets them yet.

## CSRF and cross-site setup

`CsrfGuard` covers every route of the auth controller and checks **every non-safe method**: anything except `GET`, `HEAD` and `OPTIONS` (so `POST`, `PUT`, `PATCH`, `DELETE`). Safe methods pass unchecked, so a `GET` route must never change state. `AuthModule` exports the guard for state-changing routes of other modules (see Connecting RBAC).

Rules for a non-safe method:

- No `Origin` header (not a browser cross-origin request) is allowed.
- `Origin` equal to this server's origin (`${protocol}://${host}`) is allowed. Behind a TLS proxy set `TRUST_PROXY=true`, otherwise `request.protocol` is `http` and the same-origin check fails. The proxy must also preserve `Host` or send `X-Forwarded-Host` (read only with `TRUST_PROXY=true`); if the app sees an internal host instead, every same-origin request with an `Origin` header gets 403.
- `Origin` equal to `FRONTEND_ORIGIN` **and** header `X-CSRF-Protection: 1` is allowed. The custom header forces a CORS preflight.
- Anything else: 403 `csrf_rejected`. The comparison is exact string equality.

Setup for a frontend on another origin:

1. `FRONTEND_ORIGIN=https://app.example.com`: exact origin, no path, no trailing slash (Joi checks it), and no default port (`:443` for https, `:80` for http): browsers omit it from `Origin`, so `https://app.example.com:443` never matches. Empty means same origin only. It is also the only CORS origin (`configureApp` in `src/core/app/configure-app.ts`, read once at boot); with an empty value CORS is off.
2. If the frontend is on a different **site** (not just a different origin of the same site), set `AUTH_COOKIE_CROSS_SITE=true`: both cookies become `SameSite=None; Secure`. There is no automatic detection.
3. The client sends `credentials: "include"` and the header `X-CSRF-Protection: 1` on every non-safe request (`POST`, `PUT`, `PATCH`, `DELETE`).

**HTTPS is the deployment's job.** Cookies are always `Secure` (no switch), so a browser never sends them over plain http; the app adds no HTTPS guard and no error for it. Enforce TLS and HSTS at the proxy, and set `TRUST_PROXY=true` only behind a proxy that overwrites `X-Forwarded-For` (see the registration README).

### Empty body

`logout` and `refresh` take no body, but browsers and clients often send `Content-Type: application/json` with an empty one. `src/core/app/json-body.ts` (`acceptEmptyJsonBody`) lets that through as `body === undefined` instead of Fastify's `FST_ERR_CTP_EMPTY_JSON_BODY`, so logout is always 204. Non-empty bodies keep Fastify's default parser. Nest installs its JSON parser in `app.init()`, so the helper is registered **after** `app.init()` by `configureApp` (`src/core/app/configure-app.ts`), which both `main.ts` and `test/utils/e2e-app.ts` use.

## Config

See `.env.example`. Required: `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `LOGIN_CHALLENGE_HMAC_KEY`, `JWT_ISSUER`, `JWT_AUDIENCE`, `LOGIN_LINK_BASE_URL`, plus `SMTP_*` and `MAIL_FROM` for the emails. Optional: `LOGIN_EMAIL_CONFIRMATION_ENABLED` (default `false`), `LOGIN_EMAIL_CONFIRMATION_METHOD` (`otp` | `magic_link`, default `otp`), `AUTH_THROTTLE_TTL` / `_LIMIT` (default 60000 ms / 10 per IP), `FRONTEND_ORIGIN` (default empty), `AUTH_COOKIE_CROSS_SITE` (default `false`).

The `auth` and `registration` throttlers are both named; `ThrottlerGuard` applies every throttler a route does not skip. So auth routes skip `{ default: true, registration: true }` and registration routes skip `{ default: true, auth: true }`. A new throttled route must skip the others too.

## Connecting RBAC

RBAC is built (`modules/rbac`, see its README). Its global `AccessGuard` already runs `AccessTokenGuard` and then `CsrfGuard` for every route that is not `@Public()`, so a new route does not add them itself.

- A new protected route declares `@RequirePermission(permission, action)` and reads the user with `@CurrentUserId()` (import it from `auth/decorators/current-user-id.decorator.ts`, it is not a module export). A route with neither that nor `@Public()` is 503 `authorization_unavailable` (and `/health/ready` fails). The order is access token, then CSRF, then RBAC; see the RBAC README.
- A route that must stay open (like this controller) is marked `@Public()` (`src/core/access/public.decorator.ts`); then only its own guards run.
- The JWT carries no roles; RBAC loads them from its own tables. Auth never depends on RBAC.
- `AuthModule` exports `AccessTokenGuard`, `CsrfGuard`, and `AuthService` / `AuthConfig` (only because the guards depend on them); `RbacModule` imports it.

## Client contract

For a client of the protected routes (spec §1.3.3). The client never reads the JWT or computes `exp`: the cookies are HttpOnly and the server's answer is the only source of truth. With another origin, the original request, the refresh and the retry all use `credentials: "include"` (and `X-CSRF-Protection: 1` on non-safe methods).

1. On the first 401 `invalid_session` from a protected operation, pause the other requests that got the same error.
2. If a refresh is already running, join its result; never send a second `POST /auth/refresh`.
3. On refresh `204`, retry each paused request once with the new cookies.
4. If a retry is 401 again, do not refresh any more: clear the local user state and show the login.
5. On refresh `401`, do the same: clear the state and show the login.
6. On refresh `503`, keep the user state and do not loop: show a temporary error and allow a manual retry later.
7. A `403` or `503` from the original operation never starts a refresh.

Refresh is the only reaction to 401 `invalid_session`. The retry is safe because the guard answers 401 before the handler runs, so the business operation never started. A lost response without a confirmed 401 is not retried automatically, and a body that cannot be replayed (a stream) needs a new user action. The client logs the refresh outcome (`204`, `401` or `503`, no cookie contents or tokens). The server side of this contract is pinned by `test/e2e/authorization.e2e-spec.ts` (401 from the guard, refresh 204 / 401 / 503); there is no client code in this repo.

## Layout

```text
auth/
  auth.module.ts
  auth.controller.ts                5 routes, throttling, cookies
  auth.service.ts                   login, refresh, access check
  login-challenge.service.ts        start / confirm / resend an email challenge, locking
  token.service.ts                  sign and verify the JWTs
  auth.config.ts                    typed, lazy settings
  auth.constants.ts / .errors.ts / .types.ts
  dto/                              request validation
  entities/login-attempt.entity.ts
  filters/auth-errors.filter.ts     controller-scoped: 503 for unexpected errors
  guards/access-token.guard.ts      public API
  guards/csrf.guard.ts              public API: Origin check for non-safe methods
  decorators/current-user-id.decorator.ts   public API
  utils/auth-cookies.ts
  templates/login-email.ts          subject + text of the OTP / link emails
```

Tests are not in this folder: unit specs mirror it under `test/unit/modules/auth/`, the e2e suite is in `test/e2e/`, and the shared helpers are `test/utils/auth.fixture.ts` and `test/utils/e2e-app.ts`. Crypto helpers (HMAC, constant-time compare, random digits / bytes) are in `src/core/crypto/secrets.ts`.

## Not done on purpose

- Refresh revocation, rotation and reuse detection: refresh is stateless, a stolen refresh token works until its `exp`. Logout only clears cookies.
- Cleanup of old `login_attempts` rows.
- Audit log of logins (registration has its own; auth has none).
- Allowing `FRONTEND_ORIGIN` to be a list.
