# Users: profile read

Spec: `docs/user-profile-read-spec.md`. This file records the decisions the code does not show.

## Routes

| Method | Path                   | Declaration                                                                                 | 200                            |
| ------ | ---------------------- | ------------------------------------------------------------------------------------------- | ------------------------------ |
| GET    | `/users/:userId`       | `@RequirePermission('users', 'read', { foreign: { param: 'userId', action: 'read_any' } })` | the safe profile (JSON)        |
| GET    | `/users/:userId/photo` | same                                                                                        | the photo bytes (`image/webp`) |

Only `GET`. Viewing writes nothing: no update of the user row (`updated_at` stays), the object, the JWT or RBAC.

### Status order (D1)

The global `AccessGuard` runs before pipes, so the order is **401 → 403 → 400 → 404 → 503**:

1. 401 `invalid_session`: no or bad session, or the actor is not `active`.
2. 403 `permission_denied`: no `users@read`; or a foreign id without `read_any`.
3. 400 (Nest's default validation body): `userId` does not match `/^[A-Za-z0-9_-]{1,128}$/`. Only a caller already allowed gets here; a malformed id without a session is 401, and one without `read_any` is 403. Fastify `maxParamLength` is 256 (`fastifyAdapterOptions`), so a 129-256 character id reaches this 400 instead of a router 414.
4. 404 `not_found`: no such user. A well-formed id that is not a UUID (`users.id` is `uuid`) is 404 without a query (D4), so Postgres never raises `22P02`.
5. 503 `service_unavailable`: the database or the store failed.

Error bodies are `{ statusCode, code, message }`; 404 is `Not Found`, 503 is `Service temporarily unavailable`. No body ever carries `photo_key`, a path, a bucket, a key or a storage error message.

### Foreign check (D2)

`request.params.userId === request.userId`, exact and raw, before any pipe. Anything else is foreign: an uppercased own id, a missing or non-string param (fails closed). An uppercased own id with `read_any` reads the own profile (UUID lookup is case-insensitive) and counts as foreign for audit and rate limit.

The `read_any` check is a **second** `PolicyService.decide` call after the base `read` decision. The two can in principle see different policy versions if an admin write lands between them. Each decision is audited with its own `policyVersion` on denial (`access.denied`, `action: read_any` marks a foreign denial; no target id is logged, D3).

## Safe profile

Exactly `id, email, displayName, photoUrl, status, createdAt, updatedAt` (`utils/safe-profile.ts`):

- `email` as stored (normalized: trimmed, lowercased). `displayName` may be `null`.
- `createdAt` / `updatedAt`: `Date.prototype.toISOString()` (UTC, RFC 3339).
- `photoUrl`: `${PUBLIC_API_BASE_URL without trailing "/"}/users/${encodeURIComponent(id)}/photo`; `null` when `photo_key` is null or the status is `deleting` / `deleted`. `PUBLIC_API_BASE_URL` must be https and carry no `?` or `#`.
- All five statuses (`pending, active, blocked, deleting, deleted`) are readable by an allowed caller. The status hides only the photo.
- `photo_key`, the password hash and roles never leave the module.

## Photo

- 200 headers: `Content-Type: image/webp`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, max-age=300`. They are set on the success path only: 400/404/503 carry no `Cache-Control`. The body is streamed from the store.
- 404 `not_found`: no user, no `photo_key`, or the status is `deleting` / `deleted` (the same body as a missing user).
- 503 `service_unavailable`: the row has a key but the store has no object (`inconsistent`, D8), or the store is down (`unavailable`). The key is never returned or logged.

## Object storage (D6, D7)

`src/core/object-storage/` is a generic port (`OBJECT_STORAGE`, `read` / `delete`) with no user knowledge. Drivers never throw: they return `found` / `not_found` / `unavailable` (with `errorName` only).

- `OBJECT_STORAGE_DRIVER=local` (default outside production): files under `OBJECT_STORAGE_LOCAL_DIR` (default `var/object-storage`). One development instance only. A key that escapes the root, or names a directory, is `not_found`.
- `OBJECT_STORAGE_DRIVER=s3`: any S3-compatible store (`OBJECT_STORAGE_S3_BUCKET`, `_REGION` required; `_ENDPOINT`, `_FORCE_PATH_STYLE`, `_ACCESS_KEY_ID` + `_SECRET_ACCESS_KEY` together or neither for the default credential chain).
- With `NODE_ENV=production` Joi requires `s3` and rejects `local` at startup.
- S3 `DeleteObject` answers 204 for a missing key, so `delete` runs `HeadObject` first; a 404 there is `not_found`, except `NoSuchBucket` (wrong bucket), which is `unavailable`.
- The S3 client has fixed timeouts, no env: connection 3 s, request 10 s, so a stalled store answers 503 instead of hanging.

## Rate limits (D5)

`guards/profile-throttler.guard.ts`, fixed values in `users.constants.ts`, no env: a 60 s window, **120** requests on the actor's own profile, **60** on any other. One bucket per actor per scope (`self` / `foreign`), shared by the profile and the photo routes. Storage is in-memory per instance, like the other throttlers.

- Counting starts only after the global guard allowed the request: a 401 / 403 does not consume the bucket.
- Over the limit: 429, and one `users.read` line with `result: rate_limited`. The block lasts one window.
- The response headers carry the throttler-name suffix: `X-RateLimit-Limit-users_read`, `X-RateLimit-Remaining-users_read`, `X-RateLimit-Reset-users_read`, and `Retry-After-users_read` on a 429.
- The app-wide `default` / `registration` / `auth` throttlers do not apply here.

## Audit

JSON lines through `Logger('UsersAudit')` (`users-audit.service.ts`), `{ event: 'users.read', outcome, ...fields }`, copied from an explicit whitelist:

`requestId, actorUserId, operation (profile | photo), scope (self | foreign), targetUserId, result, durationMs`, plus `dependency (database | storage), errorName` on a 503.

| `result`       | Level | When                                                       |
| -------------- | ----- | ---------------------------------------------------------- |
| `success`      | log   | foreign read answered 200 (self successes are not audited) |
| `not_found`    | warn  | 404                                                        |
| `rate_limited` | warn  | 429                                                        |
| `unavailable`  | error | 503, database or store down                                |
| `inconsistent` | error | 503, key without an object (the monitoring signal, D8)     |

- `durationMs` is Fastify's `reply.elapsedTime`, rounded; it covers the whole request, the guard included (D9).
- 401 / 403 are logged by the guard (`access.*`, see the RBAC README), not here. A 400 is not audited.
- Never logged: email, `displayName`, `photoUrl`, photo bytes, `photo_key`, password / hash, JWT, cookies, roles, the profile, bodies, headers, error messages.
- A storage failure mid-stream, after the `success` line for a photo was written, is not audited: the response is already under way.

## Not done on purpose (D10)

- OpenAPI: the project has no tooling (same as RBAC).
- A storage readiness check: a down store is a 503 per request.
- Write side: `displayName` validation, photo upload, deletion. Other features.
- A Postman collection: it covers no protected route today.

## Tests

Unit specs under `test/unit/modules/users/` and `test/unit/core/object-storage/`. `test/e2e/users.e2e-spec.ts` runs the chain over HTTP with the local driver on a temp dir (`test/setup-env.ts`); `test/utils/users.fixture.ts` holds `setProfile`, `putPhoto`, `clearPhotos`, `clearRoles` and `WEBP_BYTES`.
