# Registration

A guest registers with email + password. Depending on config the account is active at once, or waits for confirmation by an emailed code (OTP) or link (magic link). The module issues no tokens or sessions; that is the auth module's job.

## Endpoints

| Method | Path                         | Body                  | Success                                                                                                                                                      |
| ------ | ---------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| POST   | `/registration`              | `{ email, password }` | `201 { id, email, status: "active" }` (confirmation off) or `202 { confirmationRequired, method, attemptId, expiresInSeconds: 600, resendAfterSeconds: 60 }` |
| POST   | `/registration/confirm/otp`  | `{ attemptId, code }` | `200 { id, email, status: "active" }`                                                                                                                        |
| POST   | `/registration/confirm/link` | `{ token }`           | `200 { id, email, status: "active" }`                                                                                                                        |
| POST   | `/registration/resend`       | `{ email }`           | `202` same body as the 202 above                                                                                                                             |

The code and the link token only ever travel by email. They are not in responses, logs, or the database (only an HMAC-SHA256 is stored).

## Errors

All error bodies are `{ statusCode, code, message }`.

| Status | `code`                 | When                                                                                                     |
| ------ | ---------------------- | -------------------------------------------------------------------------------------------------------- |
| 400    | _(validation)_         | bad email, password policy, malformed body                                                               |
| 409    | `EMAIL_TAKEN`          | email exists, **including** an account still waiting for confirmation                                    |
| 400    | `INVALID_CONFIRMATION` | unknown / consumed / expired attempt or token, wrong code, resend for an unknown or already active email |
| 400    | `ATTEMPTS_EXHAUSTED`   | the 5 code tries are used up (a request after the 5th wrong code, even with the right one)               |
| 429    | `RESEND_TOO_SOON`      | resend within 60 s; `Retry-After` header and `retryAfterSeconds` say how long                            |
| 429    | _(throttler)_          | per-IP rate limit on register / resend                                                                   |
| 503    | `MAIL_UNAVAILABLE`     | the email could not be sent; the pending user stays and can resend                                       |

**Codes differ from auth on purpose (for now).** Registration codes are UPPER_SNAKE and an exhausted code is `400 ATTEMPTS_EXHAUSTED`; auth codes are lower_snake and the same case is `429 attempts_exhausted`. The auth spec (§1.4) fixed lower_snake codes for auth, and registration predates it. Neither is changed until the owner decides on one convention; a client must not assume they match.

## Rules worth knowing

- **Email** is trimmed and lowercased before compare/store (`normalizeEmail` in `src/modules/users/utils/normalize-email.ts`, shared with auth). `user+tag@example.com` is a different address.
- **Password**: 8+ characters, at least one letter (any alphabet) and one digit, **at most 72 UTF-8 bytes** (bcrypt only reads 72 bytes, so longer input is rejected, not truncated; Cyrillic is 2 bytes per letter). Surrounding spaces are part of the password. Stored as bcrypt cost 12.
- **The flag only affects new registrations.** A `pending` user created while it was on can still be confirmed and can still get a resend after it is switched off. Resend uses the method the attempt was issued with, not the current config.
- **OTP**: 6 digits, TTL 10 min, 5 tries. The 5th try can still succeed; the 5th wrong one burns the attempt. Attempt rows are locked (`pessimistic_write`) so parallel guesses cannot exceed the limit.
- **Magic link**: 32 random bytes (base64url, 43 chars), looked up by HMAC, one-time, TTL 10 min.
- **Resend** replaces the secret, restarts the TTL, zeroes the counter and re-arms an exhausted attempt. It keeps the same `attemptId`.
- Mail is sent **after** the transaction commits.

## Config

See `.env.example`. Registration-specific: `REGISTRATION_CONFIRMATION_ENABLED` (default `false`), `REGISTRATION_CONFIRMATION_METHOD` (`otp` | `magic_link`, default `otp`), `REGISTRATION_THROTTLE_TTL` / `_LIMIT` (default 60000 ms / 5 per IP, applied to register and resend separately), `CONFIRMATION_HMAC_SECRET`, `CONFIRMATION_LINK_BASE_URL` (the link is `<base>?token=<token>`), `SMTP_*`, `MAIL_FROM`.

The register and resend routes skip the `default` and `auth` throttlers (`@SkipThrottle({ default: true, auth: true })`), so only `registration` applies. OTP / link generation, HMAC and constant-time compare come from `src/core/crypto/secrets.ts`.

`TRUST_PROXY=true` makes Fastify take the client IP from `X-Forwarded-For`, which the rate limit keys on. Enable it **only** behind a proxy that overwrites that header; otherwise clients can spoof it and bypass the limit. Left `false` behind a proxy, all users share the proxy's IP and one counter.

## Connecting RBAC

The `user` role is assigned through the optional `ROLE_ASSIGNER` provider (`interfaces/role-assigner.interface.ts`). A synchronous hook inside someone else's transaction cannot be an event, so this is the one place where a direct call is right.

Direction of the dependency (RBAC does not import anything from here):

- `RbacModule` exports `UserRolesService`, whose `assignUserRole(userId)` structurally satisfies `RoleAssigner` (idempotent; warns and assigns nothing when the `user` role does not exist, e.g. before the RBAC bootstrap).
- `RegistrationModule` does `imports: [RbacModule]` and provides `{ provide: ROLE_ASSIGNER, useExisting: UserRolesService }`. Registration depends on RBAC, never the other way round.
- RBAC reaches the database only through TypeORM repositories of the same DataSource, so `typeorm-transactional` joins them to the activation transaction: the role commits or rolls back with the `active` status. A hand-made `QueryRunner` or `DataSource.transaction()` would commit the role separately.
- Lock order: activation holds the user row, then RBAC takes its policy-state row. RBAC never locks users, so the order cannot invert.

If another module later needs to react to "user became active" (welcome email, analytics), emit the event from `UsersService.activate` (the owner of the status), and only after commit (`runOnTransactionCommit` from `typeorm-transactional`), otherwise subscribers can see an uncommitted user. No event exists yet because nobody listens.

## Layout

```text
registration/
  registration.module.ts
  registration.controller.ts            4 routes, throttling, Retry-After
  registration.service.ts               register
  confirmation.service.ts               confirm OTP / link, resend
  confirmation-secrets.service.ts       OTP / link token generation, HMAC, constant-time compare
  confirmation-delivery.service.ts      send the secret via MailService + audit
  registration-audit.service.ts         whitelisted, masked audit log
  registration.config.ts                typed, lazy settings
  registration.constants.ts / .errors.ts / .types.ts
  dto/                                  request validation (+ password policy constraint)
  entities/registration-attempt.entity.ts
  filters/registration-validation.filter.ts   audits 400 from the ValidationPipe
  interfaces/role-assigner.interface.ts       ROLE_ASSIGNER token, provided by RBAC's UserRolesService
  utils/normalize.ts (password policy), utils/time.ts
  templates/confirmation-email.ts   subject + text of the OTP / link emails
```

Tests are not in this folder: unit specs mirror it under `test/unit/modules/registration/`, the e2e suite is `test/e2e/registration.e2e-spec.ts`, and the shared unit-test wiring is `test/utils/registration.fixture.ts`.

Password hashing is not here: `HashingService` and `UsersService.verifyCredentials` belong to the users module, which owns `password_hash`. Email sending is `MailService.send({ to, subject, text })` from `modules/mail`, a plain transport; what the email says lives here in `templates/`.

## Module boundaries

What a module exposes is what its `@Module({ exports })` lists. Registration uses `UsersService` and `HashingService` (exported by `UsersModule`) and `MailService` (exported by `MailModule`); it never touches the `User` entity or its repository. `registration_attempts.user_id` is a plain uuid column: there is no ORM relation or DB foreign key across the module boundary.

## Tests

Unit specs mock `@Transactional()`, so row locks and rollback behaviour are covered only by `test/e2e/registration.e2e-spec.ts` (real Postgres, database name must end with `_test`). All e2e files share that one database and each truncates the tables: when a second e2e file is added, run Jest with `--runInBand`.

## Not done on purpose

- Cleanup of expired attempts and long-pending users.
- Auditing malformed JSON rejected by Fastify before routing (validation failures from the pipe are audited as `VALIDATION`).
