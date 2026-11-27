/** DB-level helpers for the RBAC e2e suites. Every mutation bumps the policy version. */
import {
  Controller,
  Get,
  Module,
  NotFoundException,
  Param,
  Post,
} from '@nestjs/common';
import { NestFastifyApplication } from '@nestjs/platform-fastify';
import { DataSource } from 'typeorm';

import { RequirePermission } from '@/modules/rbac/decorators/require-permission.decorator';
import { RbacBootstrapService } from '@/modules/rbac/rbac-bootstrap.service';

import { jsonPost } from './e2e-app';

const PASSWORD = 'abcdefg1';

const bumpVersion = (ds: DataSource) =>
  ds.query('UPDATE rbac_policy_state SET version = version + 1');

/** Clears every RBAC table but the state row, whose version only ever grows. */
export async function resetRbac(ds: DataSource): Promise<void> {
  await ds.query(
    'TRUNCATE TABLE "user_roles", "role_grant_actions", "role_grants", "permission_actions", "roles", "permissions" CASCADE',
  );
  await bumpVersion(ds);
}

export async function roleIdByName(
  ds: DataSource,
  name: string,
): Promise<string> {
  const rows = await ds.query<{ id: string }[]>(
    'SELECT id FROM roles WHERE name = $1',
    [name],
  );
  if (rows.length === 0) throw new Error(`no such role: ${name}`);
  return rows[0].id;
}

export async function insertRole(
  ds: DataSource,
  name: string,
): Promise<string> {
  const rows = await ds.query<{ id: string }[]>(
    'INSERT INTO roles (name) VALUES ($1) RETURNING id',
    [name],
  );
  await bumpVersion(ds);
  return rows[0].id;
}

export async function grantRole(
  ds: DataSource,
  userId: string,
  roleName: string,
): Promise<void> {
  const roleId = await roleIdByName(ds, roleName);
  await ds.query('INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)', [
    userId,
    roleId,
  ]);
  await bumpVersion(ds);
}

export async function insertPermission(
  ds: DataSource,
  name: string,
  actions: string[],
): Promise<string> {
  const rows = await ds.query<{ id: string }[]>(
    'INSERT INTO permissions (name) VALUES ($1) RETURNING id',
    [name],
  );
  const id = rows[0].id;
  for (const action of actions) {
    await ds.query(
      'INSERT INTO permission_actions (permission_id, name) VALUES ($1, $2)',
      [id, action],
    );
  }
  await bumpVersion(ds);
  return id;
}

/** Grants `permission` to `role`: the listed actions, or all of them when omitted. */
export async function insertGrant(
  ds: DataSource,
  input: { role: string; permission: string; actions?: string[] },
): Promise<string> {
  const roleId = await roleIdByName(ds, input.role);
  const perm = await ds.query<{ id: string }[]>(
    'SELECT id FROM permissions WHERE name = $1',
    [input.permission],
  );
  if (perm.length === 0)
    throw new Error(`no such permission: ${input.permission}`);
  const rows = await ds.query<{ id: string }[]>(
    'INSERT INTO role_grants (role_id, permission_id, all_actions) VALUES ($1, $2, $3) RETURNING id',
    [roleId, perm[0].id, input.actions === undefined],
  );
  for (const action of input.actions ?? []) {
    await ds.query(
      'INSERT INTO role_grant_actions (grant_id, action) VALUES ($1, $2)',
      [rows[0].id, action],
    );
  }
  await bumpVersion(ds);
  return rows[0].id;
}

/** Registers (confirmation is off in the e2e env), logs in, returns the access cookie. */
export async function createSession(
  app: NestFastifyApplication,
  email: string,
): Promise<{ userId: string; cookie: string }> {
  const post = jsonPost(app);
  const reg = await post('/registration', { email, password: PASSWORD });
  if (reg.statusCode !== 201) throw new Error(`registration ${reg.statusCode}`);
  const userId = reg.json<{ id: string }>().id;

  const login = await post('/auth/login', { email, password: PASSWORD });
  if (login.statusCode !== 204) throw new Error(`login ${login.statusCode}`);
  const header = login.headers['set-cookie'];
  const lines = Array.isArray(header) ? header : [String(header)];
  const access = lines.find((l) => l.startsWith('access_token='));
  if (access === undefined) throw new Error('no access_token cookie');
  return { userId, cookie: access.split(';')[0] };
}

/** `createSession`, then runs the bootstrap with that user as the admin. */
export async function bootstrapWithAdmin(
  app: NestFastifyApplication,
  _ds: DataSource,
  email = 'admin@example.com',
): Promise<{ userId: string; cookie: string }> {
  const session = await createSession(app, email);
  const outcome = await app.get(RbacBootstrapService).run(session.userId);
  if (outcome !== 'bootstrapped') throw new Error(`bootstrap ${outcome}`);
  return session;
}

/** How many times the probe's `GET docs/:id` handler actually ran. */
export const probeCalls = { count: 0 };

/** Stands in for a feature module's routes, protected only by the global guard. */
@Controller('probe')
class ProbeController {
  @Get('docs/:id')
  @RequirePermission('docs', 'read')
  read(@Param('id') id: string) {
    probeCalls.count++;
    if (id !== 'known') throw new NotFoundException();
    return { id };
  }

  @Post('docs')
  @RequirePermission('docs', 'write')
  write() {
    return { ok: true };
  }

  /** No `@RequirePermission`: the guard must deny it. */
  @Get('unmarked')
  unmarked() {
    return { ok: true };
  }
}

@Module({ controllers: [ProbeController] })
export class ProbeModule {}
