# RBAC

Roles, permissions and grants live in the database. A global guard (`AccessGuard`) decides every request: a route is open only if it is marked `@Public()`, otherwise the caller must hold the permission the route names with `@RequirePermission(permission, action)`. The module also has the admin API to manage the policy, the default `user` role on activation, and a one-time bootstrap.

## Model

- **Role** `{ id, name, description }`, **permission** `{ id, name, description, actions[] }` (the actions a permission offers), **grant** `{ id, roleId, permissionId, allActions, actions[] }` (what a role may do on a permission), **user role** `(userId, roleId)`.
- Name rule (role, permission, action): trim + lowercase, then `^[a-z][a-z0-9._-]{0,63}$`. `description`: trim, at most 500 chars, `''` becomes `null`. Permission `actions`: 1 to 64, a repeat after normalisation is 400.
- A grant with `actions` absent, `[]` or `null` means all current and future actions of the permission (stored `allActions: true`, returned as `allActions: true, actions: []`). Otherwise `allActions: false` and the sorted list; every action must exist on the permission, else 400 `unknown_action`.
- `user_roles.user_id` has no foreign key (cross-module, same as `login_attempts.user_id`); the user is checked through `UsersService`. Inside RBAC the keys are real: `ON DELETE RESTRICT` to roles and permissions (Postgres raises `23001` or `23503`, both mapped to 409 `in_use`), `CASCADE` for action rows.
- Roles are never in the JWT. The user id comes only from `request.userId` (set by `AccessTokenGuard`), the permission only from the route's decorator.

## Marking a route

The global guard runs for every route of every module (`APP_GUARD` in `RbacModule`). Order: CSRF, access token (their 401 / 403 / 503 pass through), then RBAC.

- A route nobody should authenticate: `@Public()` (`src/core/access/public.decorator.ts`, on a handler or a whole controller). Then none of the global checks run; only the route's own guards do. Used by `AuthController`, `RegistrationController`, `HealthController`.
- A protected route: `@RequirePermission('users', 'read')` (`modules/rbac/decorators/require-permission.decorator.ts`). The caller needs a role with a grant on that permission that is all-actions or lists the action.
- Precedence: a handler's own `@RequirePermission` always wins over a class-level `@Public()`, so a protected route can be added to a public controller (`AuthController`, `RegistrationController`). A class `@Public()` opens only handlers without their own `@RequirePermission`. A handler with both `@Public()` and `@RequirePermission` is a configuration error: **403 `forbidden`** and an `error` log (`rbac.public_conflict`), never public.
- A route with neither is **403 `forbidden`** and an `error` log (`rbac.permission_missing`): the guard fails closed, so a forgotten decorator never opens a route.
- Do not add `AccessTokenGuard` / `CsrfGuard` to a protected route; the global guard already does it. Use `@CurrentUserId()` for the id.
- The global guard runs before route-level guards and pipes. So an unauthorised caller gets 401 / 403 before any 400 / 404, and a route-level `ThrottlerGuard` does **not** throttle requests that fail auth or RBAC on a protected route (only the ones that got through). Public routes keep their own throttling as before.
- The `users` profile routes (own `read` / `update` / `delete`) do not exist yet; the permission and the `user` grant do. The module that adds them declares `@RequirePermission('users', ...)` (see "Not done on purpose").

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

Error bodies are `{ statusCode, code, message }` (lower_snake codes, like auth). DTO validation stays Nest's default 400 body (no `code`).

| Status | `code`                | When                                                                                                                                                              |
| ------ | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | _(validation)_        | bad name, id, `actions`, `roleIds` (too many, duplicate after lowercasing)                                                                                        |
| 400    | `unknown_action`      | a grant lists an action its permission does not have                                                                                                              |
| 401    | `invalid_session`     | from `AccessTokenGuard` (see the auth README); RBAC adds nothing                                                                                                  |
| 403    | `forbidden`           | no permission, no `@RequirePermission`, or no user id. One body for every cause; never names the missing role or permission, never says whether a resource exists |
| 403    | `csrf_rejected`       | from `CsrfGuard`                                                                                                                                                  |
| 404    | `not_found`           | role, permission, grant or user does not exist (also an unknown `roleId` / `permissionId` in a grant body, or an unknown role in `roleIds`)                       |
| 409    | `name_taken`          | role or permission name already used                                                                                                                              |
| 409    | `grant_exists`        | a second grant for the same role + permission                                                                                                                     |
| 409    | `in_use`              | delete of a role or permission that is still referenced (checked, and backstopped by `ON DELETE RESTRICT`: `23001` or `23503`)                                    |
| 409    | `action_in_use`       | a permission update removes an action that a grant still lists                                                                                                    |
| 409    | `last_admin`          | the change would leave nobody with `rbac@manage` (see Invariant)                                                                                                  |
| 503    | `policy_unavailable`  | the database or a fresh snapshot is unavailable while authorizing; protected routes only                                                                          |
| 503    | `service_unavailable` | any unexpected error on an admin route (only the message is logged)                                                                                               |

## Invariant: someone always holds `rbac@manage`

"Holds" means any `user_roles` row (the user's status is ignored) whose role has a grant on the permission named `rbac`, where that permission has the action `manage` and the grant is all-actions or lists `manage`. It is checked inside every admin and bootstrap transaction after the change, so deleting or emptying the last such grant, removing `manage` from `rbac`, renaming `rbac`, renaming or deleting the role that carries it, or taking the role from the last user are all 409 `last_admin`.

Role `admin` and role `user` have no other protection. Renaming or deleting `user` is allowed and silently stops default assignment: activation logs `rbac.default_role_missing` (warn) and assigns nothing, the user still becomes active.

## Concurrency and the policy snapshot

- Every RBAC write (admin, bootstrap, default role) first takes `SELECT ... FOR UPDATE` on the single `rbac_policy_state` row, so writes serialise and every pre-check is race-free; unique constraints stay as the backstop. Lock order on activation: user row (registration), then policy state. Nothing takes them the other way round.
- Each write bumps `rbac_policy_state.version` in the same transaction as the change.
- `PolicyService` holds an in-memory snapshot and compares its version with the database on every `authorize`. On a mismatch it rebuilds the snapshot (one `REPEATABLE READ` read) and replaces the old one only after a complete, validated load. A failed reload is 503 `policy_unavailable`, never a decision on the stale snapshot. Several app instances therefore converge on the next request; nothing is pushed.
- All SQL in write and request paths goes through TypeORM repositories (`repo.query`, query builders, `repo.manager`), because only repositories join the `typeorm-transactional` transaction. The one exception is the snapshot loader's own read transaction.

## Bootstrap and first deploy

`RbacBootstrapService` runs at startup (`onModuleInit`) under the policy-state lock. There is no HTTP route for it. `PolicyService.onModuleInit` awaits `RbacBootstrapService.ready` before its first load, so the app listens with the bootstrapped policy already in memory. Both must stay in `RbacModule`; moving one out breaks that order.

"Empty" means no rows in `roles`, `permissions` and `role_grants`. Because the invariant keeps at least one role, permission and grant for good, the bootstrap can run only once; a non-empty policy is skipped with an `info` log and nothing is reassigned.

| `RBAC_BOOTSTRAP_ADMIN_USER_ID` | Policy empty | Result                                                                                     |
| ------------------------------ | ------------ | ------------------------------------------------------------------------------------------ |
| any                            | no           | skipped (`info`)                                                                           |
| empty                          | yes          | skipped (`warn`); the app starts, every protected route is 403, public routes work         |
| set, user exists               | yes          | catalog created, roles assigned (below)                                                    |
| set, no such user              | yes          | startup fails with an error naming the variable (not the id); a wrong id is a config error |

Catalog (descriptions `null`):

- permission `rbac`: `manage`; permission `users`: `read`, `read_any`, `update`, `update_any`, `delete`, `delete_any`, `list`.
- role `admin`: all actions on `rbac` and on `users` (so a later `users` action reaches admins too); role `user`: explicit `read`, `update`, `delete` on `users`.
- The named user gets `admin` only (any status). Every other `active` user without roles gets `user`; `pending` users get nothing.

First deploy: start with the variable empty, register the admin account, put its user id in `RBAC_BOOTSTRAP_ADMIN_USER_ID`, restart. Users registered in between got no role (role `user` did not exist) and receive `user` from the bootstrap. Afterwards the variable is ignored; it may stay set.

After that, `UserRolesService.assignUserRole(userId)` gives a newly activated user the `user` role. It joins the activation transaction (registration's `ROLE_ASSIGNER`, see the registration README), so a failure rolls the activation back.

## Audit and logs

JSON lines through `Logger('RbacAudit')`, each with an explicit field whitelist (no tokens, cookies, bodies, descriptions, snapshot).

| Event                         | Level | When                                                                                     |
| ----------------------------- | ----- | ---------------------------------------------------------------------------------------- |
| `rbac.admin_change`           | log   | after a committed admin write or the bootstrap: actor, operation, entity, policy version |
| `rbac.admin_rejected`         | warn  | admin route answered 400 / 403 / 404 / 409 / 503: actor, `Controller.handler`, status    |
| `rbac.access_denied`          | warn  | RBAC denied a request: actor, permission, action, operation                              |
| `rbac.access_context_failed`  | warn  | the request context could not be read (`errorName`, SQLSTATE)                            |
| `rbac.policy_reloaded`        | log   | snapshot rebuilt, with its version                                                       |
| `rbac.policy_reload_failed`   | error | snapshot rebuild failed                                                                  |
| `rbac.policy_version_changed` | log   | default role assigned (`source: default_role`)                                           |
| `rbac.default_role_missing`   | warn  | activation found no `user` role                                                          |

Operations: `role|permission|grant.create|replace|delete`, `user_roles.replace`, `bootstrap`. The guard also logs `rbac.permission_missing`, `rbac.public_conflict`, `rbac.user_missing` and `rbac.authorize_failed` (error) for fail-closed cases. `RbacAdminFilter` gets the operation name from `request.rbacOperation`, set by `AccessGuard`.

## Tests

Unit specs mirror the module under `test/unit/modules/rbac/`; locking and rollback are only proved by `test/e2e/rbac.e2e-spec.ts`, because `@Transactional` is mocked in unit specs. The e2e harness (`test/utils/e2e-app.ts`) runs migrations **before** the app initialises (the bootstrap and the snapshot read the tables at startup), forces `RBAC_BOOTSTRAP_ADMIN_USER_ID=''` in `test/setup-env.ts`, and `truncateAll` includes `user_roles`. Suites call `bootstrapWithAdmin` (`test/utils/rbac.fixture.ts`) to create the catalog and an admin session; the fixture also holds a probe controller with a `@RequirePermission` route.

## Layout

```text
rbac/
  rbac.module.ts                      APP_GUARD AccessGuard; exports UserRolesService
  roles | permissions | grants | user-roles .controller.ts / .service.ts   admin API
  policy.service.ts                   snapshot + authorize
  policy-state.service.ts             policy-state row: lock, version, last-admin query
  policy-writer.service.ts            one transaction per admin write: lock, change, invariant, bump
  rbac-bootstrap.service.ts           one-time catalog
  rbac-audit.service.ts               audit lines
  rbac.constants.ts / .errors.ts / .types.ts / .persistence.ts
  dto/                                request validation
  entities/                           roles, permissions, grants, user_roles, policy state
  filters/rbac-admin.filter.ts        admin controllers: audit + 503 for unexpected errors
  guards/access.guard.ts              the global guard
  decorators/require-permission.decorator.ts   public API
  policy/snapshot.ts                  immutable in-memory policy
```

`@Public()` is in `src/core/access/public.decorator.ts`, so core controllers can use it without depending on a module.

## Not done on purpose

- OpenAPI / Swagger: the project has no OpenAPI tooling (`@nestjs/swagger` is not installed and no route is documented). If the spec requires it, it is its own task.
- Own-profile routes (`users` `read` / `update` / `delete`): the permission and the `user` grant exist, the endpoints belong to a later module. e2e uses a test-only probe controller.
- Pushing policy changes to other instances: they pick up the new version on their next request.
- Cleanup or archiving of anything; there is no soft delete.
