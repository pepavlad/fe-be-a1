# RBAC

Roles, permissions and grants live in the database. A global guard (`AccessGuard`) decides every request: a route is open without a session only if it is marked `@Public()`, or if its handler has `@AcceptReceipt` and the request carries the receipt header (the handler then verifies the receipt itself); otherwise the caller must hold the permission the route names with `@RequirePermission(permission, action)`. The module also has the admin API to manage the policy, the default `user` role on activation, and a one-time bootstrap.

## Model

- **Role** `{ id, name, description }`, **permission** `{ id, name, description, actions[] }` (the actions a permission offers), **grant** `{ id, roleId, permissionId, allActions, actions[] }` (what a role may do on a permission), **user role** `(userId, roleId)`.
- Name rule (role, permission, action): trim + lowercase, then `^[a-z][a-z0-9._-]{0,63}$`. `description`: trim, at most 500 chars, `''` becomes `null`. Permission `actions`: 1 to 64, a repeat after normalisation is 400.
- A grant with `actions` absent, `[]` or `null` means all current and future actions of the permission (stored `allActions: true`, returned as `allActions: true, actions: []`). Otherwise `allActions: false` and the sorted list; every action must exist on the permission, else 400 `unknown_action`.
- `user_roles.user_id` has no foreign key (cross-module, same as `login_attempts.user_id`); the user is checked through `UsersService`. Inside RBAC the keys are real: `ON DELETE RESTRICT` to roles and permissions (Postgres raises `23001` or `23503`, both mapped to 409 `in_use`), `CASCADE` for action rows.
- Roles are never in the JWT. The user id comes only from `request.userId` (set by `AccessTokenGuard`), the permission only from the route's decorator.

## Marking a route

The global guard runs for every route of every module (`APP_GUARD` in `RbacModule`). It runs before route-level guards and pipes. Order, failing closed:

1. **Declaration** (`guards/route-declaration.ts`). A bad one is 503 `authorization_unavailable` (`route_configuration`) and nothing else runs. `@Public()`: allowed, nothing else runs.
2. **Receipt**: a handler with `@AcceptReceipt(header)` whose header is non-empty after trimming is allowed here (see below).
3. **Access token** (`AccessTokenGuard`): 401 `invalid_session`, or 503 `users`.
4. **CSRF** (`CsrfGuard`), only for a valid session: 403 `csrf_rejected`. Access runs first, so a request with no session is 401 even from a foreign `Origin`.
5. **RBAC** (`PolicyService.decide`): 403 `permission_denied`, or 503 `rbac_version` / `rbac_snapshot`.

Declarations:

- `@Public()` (`src/core/access/public.decorator.ts`, on a handler or a whole controller): a route nobody authenticates; only its own guards run. Used by `AuthController`, `RegistrationController`, `HealthController`.
- `@RequirePermission('users', 'read')` (`modules/rbac/decorators/require-permission.decorator.ts`): the caller needs a role with a grant on that permission that is all-actions or lists the action.
- `@RequirePermission('users', 'read', { foreign: { param: 'userId', action: 'read_any' } })`: the base pair is checked first; then, if `request.params.userId` is not exactly the caller's id (raw string, before pipes; a missing or non-string param counts as foreign), the guard decides a second time for `read_any`. A denial is 403 `permission_denied`, audited with the foreign action (`read_any`) and no target id; a failing decision is 503. `foreign.param` must match `/^[A-Za-z_][A-Za-z0-9_]*$/`; `foreign.action` is normalised like `action`.
- `@AcceptReceipt('Deletion-Receipt')` (`src/core/access/receipt.decorator.ts`): see "Receipt branch".

Precedence (`resolveDeclaration`; the guard and the startup scan share it):

| Declared                                                      | Result                                                                          |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| handler `@Public()` + a pair or a receipt on the same handler | invalid (`public_conflict`)                                                     |
| class `@Public()` + a class `@RequirePermission`              | invalid (`public_conflict`)                                                     |
| handler `@Public()` alone                                     | public                                                                          |
| a handler pair, a class pair or a handler receipt             | protected; `required = handler pair ?? class pair`, `receipt = handler receipt` |
| none of those, class `@Public()`                              | public                                                                          |
| none of those, no class `@Public()`                           | invalid (`missing`)                                                             |

So a handler's own `@RequirePermission` or `@AcceptReceipt` wins over a class `@Public()`: a protected route can live in a public controller (`AuthController`, `RegistrationController`), and a class `@Public()` opens only handlers with neither.

Bad declarations (D3): the app still starts. At bootstrap `RouteDeclarationsService` scans every controller route, logs each bad one (`access.route_invalid`, with `operation` and `reason`) and registers the readiness check `route_configuration`, so `GET /health/ready` is 503 while one exists (see the health README). A request that still reaches a bad route is 503 `authorization_unavailable` and its handler does not run, so a forgotten decorator never opens a route.

### Receipt branch

`@AcceptReceipt(header)` is a **method** decorator only (a class-level use does not compile: on a class it would open every handler, including ones that never verify a receipt). The header name is stored trimmed and lowercased and must match `^[a-z0-9][a-z0-9-]*$`, else the decorator throws at load. It may be combined with `@RequirePermission` on the same handler.

- Header present with a value that is non-empty after trimming: the guard skips access, CSRF and RBAC and allows the request. `request.userId` is **undefined**, so the handler must verify the receipt itself and must not use `@CurrentUserId()`.
- Header absent or blank: the normal chain runs. A handler with a pair is decided by it; a receipt-only handler ends in 403 `permission_denied` after access and CSRF.
- Header sent twice: Node joins a duplicated custom header into one comma-joined string, so the receipt branch is taken and the handler's own verification must reject it. A non-string value (only possible through injection) takes the normal chain.
- A receipt-branch request writes no `access.granted` line. Logging receipt use is the handler's job.
- No route uses it yet: the deletion-status route `Deletion-Receipt` is meant for does not exist (see "Not done on purpose"). e2e uses a probe route.

### Rules for handlers

- Do not add `AccessTokenGuard` / `CsrfGuard` to a protected route; the global guard already does it. Use `@CurrentUserId()` for the id.
- Unauthorised callers get 401 / 403 / 503 before any 400 / 404, and a route-level `ThrottlerGuard` does **not** throttle requests that fail the global checks (only the ones that got through). Public routes keep their own throttling.
- Ownership: after `@RequirePermission` has let the caller in, the handler loads the resource (404 if it is missing), then calls `assertOwner({ requestId, actorUserId, operation, resourceId, ownerId })` from `src/core/access/ownership.ts`. A mismatch is 403 `ownership_denied` and one `access.denied` line with `resourceId`. It lives in core so any module can call it without depending on rbac. The resource id never reaches a log before RBAC has allowed the request.
- The `users` read routes exist: `GET /users/:userId` and `GET /users/:userId/photo`, both `@RequirePermission('users', 'read', { foreign: { param: 'userId', action: 'read_any' } })` (own profile with `read`, any other with `read_any` too; see the users README). `update` / `delete` routes do not yet, though the permissions and the `user` grant do. The module that adds them declares `@RequirePermission('users', ...)` (see "Not done on purpose").

## Admin API

All routes need `rbac@manage`, are CSRF-checked for non-safe methods (send `X-CSRF-Protection: 1` from a cross-origin frontend, see the auth README), and answer `POST` `201`, `PUT` `200`, `DELETE` `204`, `GET` `200`. Ids in paths and bodies must be UUIDs (400 otherwise). Lists are ordered by `name` (roles, permissions) or `createdAt, id` (grants); `actions` and `roleIds` are sorted ascending.

| Method | Path                                    | Body                                  | Result                                                     |
| ------ | --------------------------------------- | ------------------------------------- | ---------------------------------------------------------- |
| GET    | `/admin/rbac/roles`                     |                                       | `[{ id, name, description, createdAt, updatedAt }]`        |
| POST   | `/admin/rbac/roles`                     | `{ name, description? }`              | the role                                                   |
| PUT    | `/admin/rbac/roles/:roleId`             | `{ name, description? }`              | the role (full replace)                                    |
| DELETE | `/admin/rbac/roles/:roleId`             |                                       | `204`; 409 `in_use` while a grant or a user holds the role |
| GET    | `/admin/rbac/permissions`               |                                       | permissions with their `actions`                           |
| POST   | `/admin/rbac/permissions`               | `{ name, description?, actions }`     | the permission                                             |
| PUT    | `/admin/rbac/permissions/:permissionId` | `{ name, description?, actions }`     | the permission; removing an action a grant lists is 409    |
| DELETE | `/admin/rbac/permissions/:permissionId` |                                       | `204`; 409 `in_use` while a grant uses it                  |
| GET    | `/admin/rbac/grants`                    |                                       | grants (`allActions`, `actions`)                           |
| POST   | `/admin/rbac/grants`                    | `{ roleId, permissionId, actions? }`  | the grant; one grant per role + permission                 |
| PUT    | `/admin/rbac/grants/:grantId`           | `{ roleId, permissionId, actions? }`  | the grant (may switch all-actions and a list)              |
| DELETE | `/admin/rbac/grants/:grantId`           |                                       | `204`                                                      |
| GET    | `/admin/rbac/users/:userId/roles`       |                                       | `{ userId, roleIds }`                                      |
| PUT    | `/admin/rbac/users/:userId/roles`       | `{ roleIds }` (at most 64, may be []) | `{ userId, roleIds }`, the complete new set                |

Responses carry only those fields. A no-op `PUT` (same data) still bumps the policy version and writes an audit line.

## Errors

Error bodies are exactly `{ statusCode, code, message }` (lower_snake codes, like auth). They never contain the JWT, cookies, the user id, the user's status or roles, the required permission, the policy version or snapshot data. `permission_denied` and `authorization_unavailable` were `forbidden` and `policy_unavailable` / the guard's `service_unavailable` before; the rename is a breaking change for clients. Admin routes keep their own `service_unavailable` (`RbacServiceUnavailableError`) for unexpected errors, because that is a business failure, not an authorization one. DTO validation stays Nest's default 400 body (no `code`).

| Status | `code`                      | When                                                                                                                                                                                                                                  |
| ------ | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | _(validation)_              | bad name, id, `actions`, `roleIds` (too many, duplicate after lowercasing)                                                                                                                                                            |
| 400    | `unknown_action`            | a grant lists an action its permission does not have                                                                                                                                                                                  |
| 401    | `invalid_session`           | from `AccessTokenGuard` (see the auth README); RBAC adds nothing; the reason is only in the log                                                                                                                                       |
| 403    | `permission_denied`         | the policy does not allow the pair, or a receipt-only route had no receipt. One body for every cause (`Forbidden`); never names the missing role or permission, never says whether a resource exists                                  |
| 403    | `ownership_denied`          | `assertOwner` in a feature handler: the resource exists but is not the caller's. Same body (`Forbidden`)                                                                                                                              |
| 403    | `csrf_rejected`             | from `CsrfGuard`                                                                                                                                                                                                                      |
| 404    | `not_found`                 | role, permission, grant or user does not exist (also an unknown `roleId` / `permissionId` in a grant body, or an unknown role in `roleIds`)                                                                                           |
| 409    | `name_taken`                | role or permission name already used                                                                                                                                                                                                  |
| 409    | `grant_exists`              | a second grant for the same role + permission                                                                                                                                                                                         |
| 409    | `in_use`                    | delete of a role or permission that is still referenced (checked, and backstopped by `ON DELETE RESTRICT`: `23001` or `23503`)                                                                                                        |
| 409    | `action_in_use`             | a permission update removes an action that a grant still lists                                                                                                                                                                        |
| 409    | `last_admin`                | the change would leave nobody with `rbac@manage` (see Invariant)                                                                                                                                                                      |
| 503    | `authorization_unavailable` | a dependency of the decision is down: `users` (the user lookup), `rbac_version`, `rbac_snapshot`, or `route_configuration` (a bad declaration). The dependency is logged, never in the body (`Authorization temporarily unavailable`) |
| 503    | `service_unavailable`       | any unexpected error on an admin route (only `errorName` is logged)                                                                                                                                                                   |

## Invariant: someone always holds `rbac@manage`

"Holds" means any `user_roles` row (the user's status is ignored) whose role has a grant on the permission named `rbac`, where that permission has the action `manage` and the grant is all-actions or lists `manage`. It is checked inside every admin and bootstrap transaction after the change, so deleting or emptying the last such grant, removing `manage` from `rbac`, renaming `rbac`, renaming or deleting the role that carries it, or taking the role from the last user are all 409 `last_admin`.

Role `admin` and role `user` have no other protection. Renaming or deleting `user` is allowed and silently stops default assignment: activation logs `rbac.default_role_missing` (warn) and assigns nothing, the user still becomes active.

## Concurrency and the policy snapshot

- Every RBAC write (admin, bootstrap, default role) first takes `SELECT ... FOR UPDATE` on the single `rbac_policy_state` row, so writes serialise and every pre-check is race-free; unique constraints stay as the backstop. Lock order on activation: user row (registration), then policy state. Nothing takes them the other way round.
- Each write bumps `rbac_policy_state.version` in the same transaction as the change.
- `PolicyService` holds an in-memory snapshot and compares its version with the database on every `decide`. On a mismatch it rebuilds the snapshot (one `REPEATABLE READ` read) and replaces the old one only after a complete, validated load. A failed reload is 503 `authorization_unavailable` (`rbac_snapshot`; a failed version read is `rbac_version`), never a decision on the stale snapshot. Several app instances therefore converge on the next request; nothing is pushed.
- All SQL in write and request paths goes through TypeORM repositories (`repo.query`, query builders, `repo.manager`), because only repositories join the `typeorm-transactional` transaction. The one exception is the snapshot loader's own read transaction.

## Bootstrap and first deploy

`RbacBootstrapService` runs at startup (`onModuleInit`) under the policy-state lock. There is no HTTP route for it. `PolicyService.onModuleInit` awaits `RbacBootstrapService.ready` before its first load, so the app listens with the bootstrapped policy already in memory. Both must stay in `RbacModule`; moving one out breaks that order.

"Empty" means no rows in `roles`, `permissions` and `role_grants`. Because the invariant keeps at least one role, permission and grant for good, the bootstrap can run only once; a non-empty policy is skipped with an `info` log and nothing is reassigned.

| `RBAC_BOOTSTRAP_ADMIN_USER_ID` | Policy empty | Result                                                                                                 |
| ------------------------------ | ------------ | ------------------------------------------------------------------------------------------------------ |
| any                            | no           | skipped (`info`)                                                                                       |
| empty                          | yes          | skipped (`warn`); the app starts, every protected route is 403 `permission_denied`, public routes work |
| set, user exists               | yes          | catalog created, roles assigned (below)                                                                |
| set, no such user              | yes          | startup fails with an error naming the variable (not the id); a wrong id is a config error             |

Catalog (descriptions `null`):

- permission `rbac`: `manage`; permission `users`: `read`, `read_any`, `update`, `update_any`, `delete`, `delete_any`, `list`.
- role `admin`: all actions on `rbac` and on `users` (so a later `users` action reaches admins too); role `user`: explicit `read`, `update`, `delete` on `users`.
- The named user gets `admin` only (any status). Every other `active` user without roles gets `user`; `pending` users get nothing.

First deploy: start with the variable empty, register the admin account, put its user id in `RBAC_BOOTSTRAP_ADMIN_USER_ID`, restart. Users registered in between got no role (role `user` did not exist) and receive `user` from the bootstrap. Afterwards the variable is ignored; it may stay set.

After that, `UserRolesService.assignUserRole(userId)` gives a newly activated user the `user` role. It joins the activation transaction (registration's `ROLE_ASSIGNER`, see the registration README), so a failure rolls the activation back.

## Audit and logs

JSON lines through `Logger('RbacAudit')` (`{ event, outcome, ...fields }`), each with an explicit field whitelist: no JWT, `Cookie` / `Set-Cookie`, keys, passwords, challenges, bodies, headers, role or permission lists, snapshot, messages. Errors are logged by `errorName` only, because a message can quote input.

| Event                         | Level | When                                                                                     |
| ----------------------------- | ----- | ---------------------------------------------------------------------------------------- |
| `rbac.admin_change`           | log   | after a committed admin write or the bootstrap: actor, operation, entity, policy version |
| `rbac.admin_rejected`         | warn  | admin route answered 400 / 403 / 404 / 409 / 503: actor, `Controller.handler`, status    |
| `rbac.access_context_failed`  | warn  | the request context could not be read (`errorName`, SQLSTATE)                            |
| `rbac.policy_reloaded`        | log   | snapshot rebuilt, with its version                                                       |
| `rbac.policy_reload_failed`   | error | snapshot rebuild failed (`errorName`, not the message)                                   |
| `rbac.policy_version_changed` | log   | default role assigned (`source: default_role`)                                           |
| `rbac.default_role_missing`   | warn  | activation found no `user` role                                                          |

Operations: `role|permission|grant.create|replace|delete`, `user_roles.replace`, `bootstrap`. `RbacAdminFilter` gets the operation name from `request.rbacOperation`, set by `AccessGuard`.

### Authorization decisions (`access.*`)

One line per decision, written by the guard (`RbacAuditService`) and by `assertOwner`. `requestId` is Fastify's `request.id`; `operation` is `Controller.handler`; `policyVersion` is the snapshot version that decided. The resource id appears only after RBAC has allowed the request (`ownership_denied`).

| Event                     | Level | Outcome   | When                                                         | Fields                                                                                                                                                                                                                                                               |
| ------------------------- | ----- | --------- | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `access.session_rejected` | warn  | `failure` | 401                                                          | `requestId, operation, category`: `missing`, `malformed`, `signature`, `expired`, `claims`, `token_use`, `user_inactive`                                                                                                                                             |
| `access.denied`           | warn  | `failure` | 403 after a valid session                                    | `requestId, operation, actorUserId, category`, plus `permission, action, policyVersion` for `permission_denied` after a decision. `category`: `csrf_rejected`, `permission_denied`, `ownership_denied` (from `assertOwner`, with `resourceId`, no permission fields) |
| `access.granted`          | log   | `success` | allowed, method not GET / HEAD / OPTIONS (no per-route flag) | `requestId, operation, actorUserId, permission, action, policyVersion`                                                                                                                                                                                               |
| `access.unavailable`      | error | `failure` | 503                                                          | `requestId, operation, dependency`: `users`, `rbac_version`, `rbac_snapshot`, `route_configuration`                                                                                                                                                                  |
| `access.route_invalid`    | error | `failure` | startup scan found a bad declaration                         | `operation, reason` (`missing` or `public_conflict`)                                                                                                                                                                                                                 |

- Public routes and receipt-branch requests write no `access.*` line (a receipt-branch request logs no `access.granted`; the handler logs receipt use).
- `access.denied` with category `ownership_denied` is written by `assertOwner` under logger context `AccessAudit`, while the guard's events use `RbacAudit`. Log pipelines should filter on the `event` field, not on the context.
- Rejections on admin routes are logged twice on purpose: `access.*` from the guard (the authorization decision audit) and `rbac.admin_rejected` from `RbacAdminFilter` (the admin audit trail).
- There is no external audit sink: lines go to the local stdout logger, so there is no audit-channel readiness check.

## Tests

Unit specs mirror the module under `test/unit/modules/rbac/`; locking and rollback are only proved by `test/e2e/rbac.e2e-spec.ts`, because `@Transactional` is mocked in unit specs. The e2e harness (`test/utils/e2e-app.ts`) runs migrations **before** the app initialises (the bootstrap and the snapshot read the tables at startup), forces `RBAC_BOOTSTRAP_ADMIN_USER_ID=''` in `test/setup-env.ts`, and `truncateAll` includes `user_roles`. Suites call `bootstrapWithAdmin` (`test/utils/rbac.fixture.ts`) to create the catalog and an admin session; the fixture also holds a probe module: routes with `@RequirePermission` (`docs`, `notes`), an ownership route that calls `assertOwner`, a route with `@AcceptReceipt` plus `@RequirePermission`, an unmarked route (for the 503 / readiness cases), and call counters to prove the handler or `decide` did not run. `test/e2e/authorization.e2e-spec.ts` covers the whole chain: order, causes, ownership, receipt, readiness, the refresh contract for clients and log hygiene.

## Layout

```text
rbac/
  rbac.module.ts                      APP_GUARD AccessGuard; exports UserRolesService
  roles | permissions | grants | user-roles .controller.ts / .service.ts   admin API
  policy.service.ts                   snapshot + decide
  policy-state.service.ts             policy-state row: lock, version, last-admin query
  policy-writer.service.ts            one transaction per admin write: lock, change, invariant, bump
  rbac-bootstrap.service.ts           one-time catalog
  rbac-audit.service.ts               audit lines
  rbac.constants.ts / .errors.ts / .types.ts / .persistence.ts
  dto/                                request validation
  entities/                           roles, permissions, grants, user_roles, policy state
  filters/rbac-admin.filter.ts        admin controllers: audit + 503 for unexpected errors
  guards/access.guard.ts              the global guard
  guards/route-declaration.ts         resolveDeclaration: precedence rules
  route-declarations.service.ts       startup scan, readiness check
  decorators/require-permission.decorator.ts   public API
  policy/snapshot.ts                  immutable in-memory policy
```

`@Public()`, `@AcceptReceipt()`, `assertOwner` and the 503 / ownership errors are in `src/core/access/`, so core controllers and other modules can use them without depending on rbac.

## Not done on purpose

- OpenAPI / Swagger (spec §1.3.2, §1.6): the project has no OpenAPI tooling (`@nestjs/swagger` is not installed and no route is documented). It is its own plan.
- The deletion-status route that `Deletion-Receipt` is meant for: it does not exist, so `@AcceptReceipt` has no production user yet and the branch is tested through a probe.
- Own-profile `update` / `delete` routes: the permission and the `user` grant exist, the endpoints belong to a later module (`read` exists: `GET /users/:userId` and `/users/:userId/photo`). e2e uses a test-only probe controller.
- Pushing policy changes to other instances: they pick up the new version on their next request.
- Cleanup or archiving of anything; there is no soft delete.
