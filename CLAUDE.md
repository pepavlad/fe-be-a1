# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
npm run start:dev          # dev server, watch mode
npm run build              # nest build (deletes dist/ first)
npm run lint               # eslint --fix over src, apps, libs, test
npm run format             # prettier --write src + test
npm test                   # unit tests (test/unit/**, *.spec.ts; config in package.json)
npx jest test/unit/path/to/file.spec.ts  # single unit test file
npx jest -t "test name"                # single test by name
npm run test:e2e           # e2e (test/e2e/*.e2e-spec.ts, config test/jest-e2e.json); needs Postgres up and `POSTGRES_DB` ending in `_test` (it TRUNCATEs tables and refuses to start otherwise; it runs migrations itself, before app init)

docker compose up -d       # local Postgres (reads .env)

npm run migration:generate # diff entities -> src/database/migrations/Migration*
npm run migration:run | migration:revert | migration:show
```

## Architecture

NestJS 11 on **Fastify** (not Express). `src/main.ts` creates the app with `FastifyAdapter(fastifyAdapterOptions())` and hands it to `configureApp(app, configService)` (both in `src/core/app/configure-app.ts`, shared with the e2e harness `test/utils/e2e-app.ts` so tests run the same HTTP stack). Together they wire `@fastify/compress`, `@fastify/cookie` (secret from `COOKIE_SECRET`), global `ValidationPipe(validationPipeOptions)` (`src/core/app/validation.ts`: `whitelist` + `transform`, shared with the HTTP tests), `FastifyAdapter({ trustProxy })` driven by `TRUST_PROXY`, CORS limited to `FRONTEND_ORIGIN` (off when empty), `acceptEmptyJsonBody` from `core/app/json-body.ts` (registered after `app.init()`; lets a body-less `application/json` POST through), and `initializeTransactionalContext()` from `typeorm-transactional`. Use Fastify plugins/types there, not Express ones.

- `src/core/*` — infrastructure modules (config, crypto, database, health, object-storage, throttler, root `app/AppModule`).
- `src/modules/*` — feature modules (`users`, `mail`, `registration`, `auth`, `rbac`; `AuthModule` and `RbacModule` are imported by `AppModule`). `users` has a controller (`GET /users/:userId`, `/users/:userId/photo`). A new feature module must be added to the `imports` of `AppModule` manually.
- `src/database/` — TypeORM CLI `data-source.ts` and `migrations/`.

### Modular monolith

One deployable process, features isolated per module. Boundary rules:

- Module = `src/modules/<name>/` with its own `*.module.ts`. Only what is in the module's `exports` is public.
- Do not import another module's entities, repositories or internal services. Go through an exported service of that module.
- Cross-module entity relations: by id only (no `@ManyToOne` across the boundary) unless explicitly decided otherwise.
- `core/*` never depends on `modules/*`. Dependency direction is `modules -> core` only.
- Side effects that another module should not know about (e.g. send email after registration) go through events, not direct calls.

### Config

`ConfigService` (`src/core/config/`) extends Nest's and is typed by the `Config` interface. Adding an env var requires touching **both** `config.types.ts` and the Joi schema in `config.validation.ts`; app fails at startup on invalid env. `get()` is typed to return `string` regardless of the `Config` field type, so wrap numbers in `Number(...)` and booleans in `String(...) === 'true'`, as existing code does.

### Database

- Two separate DataSources with duplicated settings: `core/database/database.module.ts` (runtime, from `ConfigService`) and `database/data-source.ts` (CLI, from `process.env` via dotenv). Change connection options in both.
- Entities: any `*.entity.ts` under `src/` is picked up by glob. Migrations must be named `*.migration.ts` in `src/database/migrations/` to be picked up by glob.
- The TypeORM CLI loads entities through ts-node **without** the `@/` alias: inside `*.entity.ts` files import with relative paths. `data-source.ts` must keep a single (default) export or the CLI refuses it.
- `@Transactional()` works because `DatabaseModule` registers the DataSource via `addTransactionalDataSource`.
- `POSTGRES_SYNCHRONIZE` defaults false; use migrations. `POSTGRES_MIGRATIONS_RUN=true` runs pending migrations on app boot.

### Env

Required: `PORT`, `NODE_ENV` (`development|production`), `COOKIE_SECRET`, `POSTGRES_{HOST,PORT,USER,PASSWORD,DB}`, `CONFIRMATION_HMAC_SECRET` (>= 32 chars, different from the three auth secrets), `CONFIRMATION_LINK_BASE_URL`, `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `LOGIN_CHALLENGE_HMAC_KEY` (each >= 32 bytes, pairwise different, empty in `.env.example`), `JWT_ISSUER`, `JWT_AUDIENCE`, `LOGIN_LINK_BASE_URL`, `PUBLIC_API_BASE_URL` (https, builds photo URLs), `SMTP_HOST`, `SMTP_PORT`, `MAIL_FROM`. Optional: `HEALTH_CHECK_ENABLED`, `THROTTLE_GLOBAL_TTL/LIMIT`, `TRUST_PROXY` (see `.env.example` before enabling), `REGISTRATION_CONFIRMATION_ENABLED/METHOD`, `REGISTRATION_THROTTLE_TTL/LIMIT`, `LOGIN_EMAIL_CONFIRMATION_ENABLED/METHOD`, `AUTH_THROTTLE_TTL/LIMIT`, `FRONTEND_ORIGIN` (exact origin, empty = same origin only), `AUTH_COOKIE_CROSS_SITE`, `RBAC_BOOTSTRAP_ADMIN_USER_ID` (existing user who becomes `admin` when the RBAC policy is empty; empty = bootstrap skipped, every protected route 403), `OBJECT_STORAGE_DRIVER` (`local|s3`, default `local`; required and must be `s3` in production), `OBJECT_STORAGE_LOCAL_DIR`, `OBJECT_STORAGE_S3_{BUCKET,REGION}` (required with `s3`), `OBJECT_STORAGE_S3_{ENDPOINT,FORCE_PATH_STYLE,ACCESS_KEY_ID,SECRET_ACCESS_KEY}`, `SMTP_USER/PASSWORD`, `POSTGRES_{SYNCHRONIZE,LOGGING,MIGRATIONS_RUN}`. `.env` is gitignored; copy `.env.example` to `.env` to start.

## Conventions and gotchas

- Import via `@/` alias (`@/core/config/config.service`); it is the only alias in `tsconfig.json`. README mentions `@config/...` — that alias does not exist.
- `@/` is mapped for Jest in both configs (`package.json` for unit, `test/jest-e2e.json` for e2e).
- `ThrottlerGuard` is **not** global. `core/throttler` defines a `default` throttler (`THROTTLE_GLOBAL_*`) and named `registration` (`REGISTRATION_THROTTLE_*`) and `auth` (`AUTH_THROTTLE_*`) ones; routes opt in with `@UseGuards(ThrottlerGuard)` and pick throttlers via `@SkipThrottle(...)`. Every throttler not skipped applies, so registration routes skip `{ default, auth }` and auth routes skip `{ default, registration }`.
- Access control is a global `AccessGuard` (`RbacModule`, `APP_GUARD`): every new route needs `@RequirePermission(permission, action)` (`modules/rbac/decorators/`) or `@Public()` (`core/access/public.decorator.ts`); with neither it is 503 `authorization_unavailable` and `/health/ready` fails. A handler's `@RequirePermission` wins over a class `@Public()`; a handler with both is 503 `authorization_unavailable` too (`public_conflict`, `access.route_invalid`). Order: declaration, receipt, access token, CSRF, then RBAC (access before CSRF, so no session is 401 even from a foreign Origin). `@AcceptReceipt(header)` (`core/access/receipt.decorator.ts`, methods only) lets a non-empty header skip all of that: the handler must verify the receipt itself and `request.userId` is unset. A handler that loads a resource calls `assertOwner` (`core/access/ownership.ts`, 404 first if missing) for 403 `ownership_denied`. Do not add `AccessTokenGuard` / `CsrfGuard` to a protected route; the global guard runs them (and before route-level guards, so a route `ThrottlerGuard` does not throttle requests that fail auth). Details in `modules/rbac/README.MD`.
- Module layout follows Nest conventions: `<name>.module|controller|service.ts` at the module root, then `dto/`, `entities/`, `filters/`, `interfaces/`, `utils/`. No tests in `src/`. No `index.ts` barrels: a module's public API is its `@Module({ exports })` (e.g. `UsersModule` exports `UsersService`, `HashingService`; `MailModule` exports `MailService`; `RbacModule` exports `UserRolesService` (registration's `ROLE_ASSIGNER`); `AuthModule` exports `AccessTokenGuard`, `CsrfGuard` and, only because the guards depend on them, `AuthService` and `AuthConfig`; the `@CurrentUserId()` decorator is not a module export but is imported directly from `modules/auth/decorators/current-user-id.decorator.ts`). `core/crypto/secrets.ts` holds the shared HMAC / constant-time / random helpers. Other modules import those classes and plain types (`users.types.ts`, `users.errors.ts`), never entities or repositories.
- Tests live in `test/`, never in `src/`: `test/unit/` mirrors `src/` (`src/modules/users/users.service.ts` -> `test/unit/modules/users/users.service.spec.ts`) and imports code via `@/...`; `test/e2e/` holds `*.e2e-spec.ts`; `test/utils/` holds shared helpers (e2e harness: `test/utils/e2e-app.ts`). `nest-cli.json` sets `generateOptions.spec: false`, so `nest g` does not create co-located specs; add the spec under `test/unit/` by hand.
- e2e (`test/e2e/*.e2e-spec.ts`) runs against real Postgres; `test/setup-env.ts` loads `.env` and fills test defaults (it forces `NODE_ENV=development`, the schema rejects Jest's `test`). `@Transactional()` is mocked in unit specs, so locking/rollback behaviour is only covered by e2e. `test/setup-env.ts` forces `RBAC_BOOTSTRAP_ADMIN_USER_ID=''`, suites call `bootstrapWithAdmin` (`test/utils/rbac.fixture.ts`) to get the RBAC catalog and an admin, and `truncateAll` includes `user_roles`. e2e files share one database and truncate it: `npm run test:e2e` already passes `--runInBand`. Needs an existing database whose name ends in `_test`, e.g. `POSTGRES_DB=mnt_test npm run test:e2e`.
- Run `npm install` first; `node_modules` is not committed.
- A module gets a `README.MD` next to its code only when it has decisions the code does not show (current: `core/config`, `core/health`, `modules/registration`, `modules/auth`, `modules/rbac`, `modules/users`). It is not required for every module; simple modules document their contract in JSDoc on the exported service.
