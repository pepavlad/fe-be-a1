/**
 * The global authorization chain end to end, through the probe routes:
 * declaration → receipt → access token (401) → CSRF (403) → RBAC (403 / 503)
 * → validation (400) → handler (ownership, 404).
 */
import { NestFastifyApplication } from '@nestjs/platform-fastify';
import * as jwt from 'jsonwebtoken';
import type { Response as InjectResponse } from 'light-my-request';
import { DataSource } from 'typeorm';

import { ConfigService } from '@/core/config/config.service';
import { PolicyStateService } from '@/modules/rbac/policy-state.service';
import { PolicyService } from '@/modules/rbac/policy.service';
import { UsersService } from '@/modules/users/users.service';

import {
  captureLogs,
  createE2eApp,
  installConfigOverrides,
  jsonPost,
  truncateAll,
} from '../utils/e2e-app';
import {
  bootstrapWithAdmin,
  probeCalls,
  ProbeModule,
  probeNotes,
  resetRbac,
  roleIdByName,
} from '../utils/rbac.fixture';

const PASSWORD = 'abcdefg1';
const FRONTEND_ORIGIN = 'https://app.example.com';
const FOREIGN_ORIGIN = 'https://evil.example';

const INVALID_SESSION = {
  statusCode: 401,
  code: 'invalid_session',
  message: 'Invalid session',
};
const PERMISSION_DENIED = {
  statusCode: 403,
  code: 'permission_denied',
  message: 'Forbidden',
};
const OWNERSHIP_DENIED = {
  statusCode: 403,
  code: 'ownership_denied',
  message: 'Forbidden',
};
const CSRF_REJECTED = {
  statusCode: 403,
  code: 'csrf_rejected',
  message: 'Request rejected',
};
const UNAVAILABLE = {
  statusCode: 503,
  code: 'authorization_unavailable',
  message: 'Authorization temporarily unavailable',
};

interface Session {
  userId: string;
  email: string;
  access: string;
  refresh: string;
}

function setCookieLines(res: InjectResponse): string[] {
  const header = res.headers['set-cookie'];
  if (header === undefined) return [];
  return Array.isArray(header) ? header : [String(header)];
}

function cookieValue(res: InjectResponse, name: string): string {
  const line = setCookieLines(res).find((l) => l.startsWith(`${name}=`));
  if (line === undefined) throw new Error(`no ${name} cookie`);
  return line.split(';')[0].slice(name.length + 1);
}

describe('Authorization chain (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let config: ConfigService;
  let configOverrides: Record<string, unknown>;
  let logs: string[];
  let admin: { userId: string; cookie: string };
  let notesPermissionId: string;
  /** Every captured line of the suite, for the log hygiene test. */
  const allLogs: string[] = [];
  /** Every token issued or crafted in the suite. */
  const tokens = new Set<string>();

  const overrides = () => configOverrides;

  const track = (token: string) => {
    tokens.add(token);
    return token;
  };

  /** Registers (confirmation is off), logs in, keeps both tokens. */
  const session = async (email: string): Promise<Session> => {
    const post = jsonPost(app);
    const reg = await post('/registration', { email, password: PASSWORD });
    expect(reg.statusCode).toBe(201);
    const login = await post('/auth/login', { email, password: PASSWORD });
    expect(login.statusCode).toBe(204);
    return {
      userId: reg.json<{ id: string }>().id,
      email,
      access: track(cookieValue(login, 'access_token')),
      refresh: track(cookieValue(login, 'refresh_token')),
    };
  };

  const adminSend = (
    method: 'POST' | 'PUT' | 'DELETE',
    url: string,
    payload?: unknown,
  ) =>
    app.inject({
      method,
      url,
      headers:
        payload === undefined
          ? { cookie: admin.cookie }
          : { cookie: admin.cookie, 'content-type': 'application/json' },
      payload: payload === undefined ? undefined : JSON.stringify(payload),
    });

  /** Grants `notes:<actions>` to a role through the admin API; returns the grant id. */
  const grantNotes = async (role: string, actions: string[]) => {
    const res = await adminSend('POST', '/admin/rbac/grants', {
      roleId: await roleIdByName(dataSource, role),
      permissionId: notesPermissionId,
      actions,
    });
    expect(res.statusCode).toBe(201);
    return res.json<{ id: string }>().id;
  };

  const getNote = (id: string, headers: Record<string, string> = {}) =>
    app.inject({ method: 'GET', url: `/probe/notes/${id}`, headers });

  const accessCookie = (token: string) => ({ cookie: `access_token=${token}` });

  const setStatus = (userId: string, status: string) =>
    dataSource.query('UPDATE users SET status = $1 WHERE id = $2', [
      status,
      userId,
    ]);

  const sign = (
    claims: Record<string, unknown>,
    secret = config.get('JWT_ACCESS_SECRET'),
  ) => track(jwt.sign(claims, secret, { algorithm: 'HS256' }));

  /** Access-token claims for `sub`, valid unless overridden. */
  const claimsFor = (sub: string, extra: Record<string, unknown> = {}) => {
    const now = Math.floor(Date.now() / 1000);
    return {
      sub,
      iss: config.get('JWT_ISSUER'),
      aud: config.get('JWT_AUDIENCE'),
      token_use: 'access',
      iat: now,
      exp: now + 600,
      ...extra,
    };
  };

  const hasLine = (...parts: string[]) =>
    logs.some((l) => parts.every((p) => l.includes(p)));

  beforeAll(async () => {
    const startup: string[] = [];
    captureLogs(startup);
    ({ app, dataSource, config } = await createE2eApp({
      mailer: { send: () => Promise.resolve() },
      extraImports: [ProbeModule],
      bootConfig: { FRONTEND_ORIGIN },
    }));
    allLogs.push(...startup);
    jest.restoreAllMocks();
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    configOverrides = {};
    installConfigOverrides(config, overrides);
    logs = [];
    captureLogs(logs);
    probeCalls.count = 0;
    probeNotes.clear();
    await truncateAll(dataSource);
    await resetRbac(dataSource);
    admin = await bootstrapWithAdmin(app, dataSource);
    track(admin.cookie.split('=')[1]);
    const perm = await adminSend('POST', '/admin/rbac/permissions', {
      name: 'notes',
      actions: ['read', 'write'],
    });
    expect(perm.statusCode).toBe(201);
    notesPermissionId = perm.json<{ id: string }>().id;
    // Setup lines (the admin's own access.granted) count for hygiene only.
    allLogs.push(...logs.splice(0));
  });

  afterEach(() => {
    allLogs.push(...logs);
    jest.restoreAllMocks();
  });

  it('order: foreign Origin + no cookie → 401 invalid_session; + valid session → 403 csrf_rejected; + FRONTEND_ORIGIN and X-CSRF-Protection: 1 → 201', async () => {
    const user = await session('writer@example.com');
    await grantNotes('user', ['write']);
    const post = jsonPost(app);
    const body = { title: 'hello' };

    const noCookie = await post('/probe/notes', body, {
      origin: FOREIGN_ORIGIN,
    });
    expect(noCookie.statusCode).toBe(401);
    expect(noCookie.json()).toEqual(INVALID_SESSION);

    const foreign = await post('/probe/notes', body, {
      origin: FOREIGN_ORIGIN,
      ...accessCookie(user.access),
    });
    expect(foreign.statusCode).toBe(403);
    expect(foreign.json()).toEqual(CSRF_REJECTED);
    expect(
      hasLine(
        '"event":"access.denied"',
        '"category":"csrf_rejected"',
        `"actorUserId":"${user.userId}"`,
      ),
    ).toBe(true);
    expect(probeCalls.count).toBe(0);

    configOverrides = { FRONTEND_ORIGIN };
    const trusted = await post('/probe/notes', body, {
      origin: FRONTEND_ORIGIN,
      'x-csrf-protection': '1',
      ...accessCookie(user.access),
    });
    expect(trusted.statusCode).toBe(201);
    expect(trusted.json()).toEqual({ ok: true });
    expect(probeCalls.count).toBe(1);
    expect(
      hasLine(
        '"event":"access.granted"',
        '"operation":"ProbeController.createNote"',
        '"permission":"notes"',
        '"action":"write"',
      ),
    ).toBe(true);
  });

  type Cause = [
    string,
    string,
    (user: Session) => Promise<Record<string, string>>,
  ];

  const causes: Cause[] = [
    ['no cookie', 'missing', () => Promise.resolve({})],
    [
      'Authorization: Bearer <valid access> only',
      'missing',
      (u) => Promise.resolve({ authorization: `Bearer ${u.access}` }),
    ],
    [
      'access_token=abc',
      'malformed',
      () => Promise.resolve(accessCookie('abc')),
    ],
    [
      'signed with a foreign key',
      'signature',
      (u) =>
        Promise.resolve(
          accessCookie(sign(claimsFor(u.userId), 'f'.repeat(48))),
        ),
    ],
    [
      'refresh token in the access cookie',
      'signature',
      (u) => Promise.resolve(accessCookie(u.refresh)),
    ],
    [
      'expired',
      'expired',
      (u) => {
        const now = Math.floor(Date.now() / 1000);
        return Promise.resolve(
          accessCookie(
            sign(claimsFor(u.userId, { iat: now - 7200, exp: now - 3600 })),
          ),
        );
      },
    ],
    [
      'wrong aud',
      'claims',
      (u) =>
        Promise.resolve(
          accessCookie(sign(claimsFor(u.userId, { aud: 'someone-else' }))),
        ),
    ],
    [
      "access key, token_use: 'refresh'",
      'token_use',
      (u) =>
        Promise.resolve(
          accessCookie(sign(claimsFor(u.userId, { token_use: 'refresh' }))),
        ),
    ],
    ...(['pending', 'blocked', 'deleting', 'deleted'] as const).map(
      (status): Cause => [
        `user ${status}`,
        'user_inactive',
        async (u) => {
          await setStatus(u.userId, status);
          return accessCookie(u.access);
        },
      ],
    ),
    [
      'user row deleted',
      'user_inactive',
      async (u) => {
        await dataSource.query('DELETE FROM users WHERE id = $1', [u.userId]);
        return accessCookie(u.access);
      },
    ],
  ];

  it.each(causes)(
    '401 for each cause, logged with its category: %s → %s',
    async (_name, category, headersFor) => {
      const user = await session('cause@example.com');
      await grantNotes('user', ['read']);
      probeNotes.set('n1', user.userId);
      const headers = await headersFor(user);

      const res = await getNote('n1', headers);

      expect(res.statusCode).toBe(401);
      expect(res.json()).toEqual(INVALID_SESSION);
      expect(
        hasLine(
          '"event":"access.session_rejected"',
          `"category":"${category}"`,
          '"operation":"ProbeController.note"',
        ),
      ).toBe(true);
      expect(probeCalls.count).toBe(0);
    },
  );

  it('blocking an active user makes the next request with the same JWT 401', async () => {
    const user = await session('blockme@example.com');
    await grantNotes('user', ['read']);
    probeNotes.set('n1', user.userId);
    expect((await getNote('n1', accessCookie(user.access))).statusCode).toBe(
      200,
    );
    probeCalls.count = 0;

    await setStatus(user.userId, 'blocked');
    const res = await getNote('n1', accessCookie(user.access));

    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual(INVALID_SESSION);
    expect(probeCalls.count).toBe(0);
  });

  it("granting notes:read to the user's role allows the same JWT on the next request; revoking it gives 403 again", async () => {
    const user = await session('grantee@example.com');
    probeNotes.set('n1', user.userId);
    const headers = accessCookie(user.access);

    const before = await getNote('n1', headers);
    expect(before.statusCode).toBe(403);
    expect(before.json()).toEqual(PERMISSION_DENIED);
    expect(probeCalls.count).toBe(0);

    const grantId = await grantNotes('user', ['read']);
    const granted = await getNote('n1', headers);
    expect(granted.statusCode).toBe(200);
    expect(granted.json()).toEqual({ id: 'n1' });
    expect(probeCalls.count).toBe(1);

    const revoke = await adminSend('DELETE', `/admin/rbac/grants/${grantId}`);
    expect(revoke.statusCode).toBe(204);
    const after = await getNote('n1', headers);
    expect(after.statusCode).toBe(403);
    expect(after.json()).toEqual(PERMISSION_DENIED);
    expect(probeCalls.count).toBe(1);
  });

  it('403 permission_denied for an existing and a missing note id alike, handler not called', async () => {
    const user = await session('noread@example.com');
    probeNotes.set('n1', user.userId);

    const existing = await getNote('n1', accessCookie(user.access));
    const missing = await getNote('nope', accessCookie(user.access));

    expect(existing.statusCode).toBe(403);
    expect(existing.json()).toEqual(PERMISSION_DENIED);
    expect(missing.statusCode).toBe(403);
    expect(missing.body).toBe(existing.body);
    expect(probeCalls.count).toBe(0);
    expect(
      hasLine(
        '"event":"access.denied"',
        '"category":"permission_denied"',
        '"permission":"notes"',
        '"action":"read"',
        '"policyVersion":',
      ),
    ).toBe(true);
    // The resource id is logged only after RBAC allowed the request.
    expect(logs.some((l) => l.includes('resourceId'))).toBe(false);
  });

  it('ownership: owner 200; another user with notes:read 403 ownership_denied, log has resourceId; missing id 404', async () => {
    const owner = await session('owner@example.com');
    const other = await session('other@example.com');
    await grantNotes('user', ['read']);
    probeNotes.set('n1', owner.userId);

    const own = await getNote('n1', accessCookie(owner.access));
    expect(own.statusCode).toBe(200);
    expect(own.json()).toEqual({ id: 'n1' });

    const foreign = await getNote('n1', accessCookie(other.access));
    expect(foreign.statusCode).toBe(403);
    expect(foreign.json()).toEqual(OWNERSHIP_DENIED);
    expect(
      hasLine(
        '"event":"access.denied"',
        '"category":"ownership_denied"',
        `"actorUserId":"${other.userId}"`,
        '"operation":"ProbeController.note"',
        '"resourceId":"n1"',
      ),
    ).toBe(true);

    const missing = await getNote('nope', accessCookie(other.access));
    expect(missing.statusCode).toBe(404);
  });

  it('400 for an invalid body only after authorization: no cookie → 401, permitted user → 400', async () => {
    const user = await session('validator@example.com');
    await grantNotes('user', ['write']);
    const post = jsonPost(app);

    const anonymous = await post('/probe/notes', { title: '' });
    expect(anonymous.statusCode).toBe(401);
    expect(anonymous.json()).toEqual(INVALID_SESSION);

    const permitted = await post(
      '/probe/notes',
      { title: '' },
      accessCookie(user.access),
    );
    expect(permitted.statusCode).toBe(400);
    expect(probeCalls.count).toBe(0);
  });

  it('503 authorization_unavailable when the user lookup fails; decide not called', async () => {
    const user = await session('lookup@example.com');
    await grantNotes('user', ['read']);
    probeNotes.set('n1', user.userId);
    jest
      .spyOn(app.get(UsersService), 'findStatusById')
      .mockRejectedValueOnce(new Error('down'));
    const decide = jest.spyOn(app.get(PolicyService), 'decide');

    const res = await getNote('n1', accessCookie(user.access));

    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual(UNAVAILABLE);
    expect(decide).not.toHaveBeenCalled();
    expect(
      hasLine(
        '"event":"access.unavailable"',
        '"dependency":"users"',
        '"operation":"ProbeController.note"',
      ),
    ).toBe(true);
    expect(probeCalls.count).toBe(0);
  });

  it('503 when the policy version read fails', async () => {
    const user = await session('version@example.com');
    await grantNotes('user', ['read']);
    probeNotes.set('n1', user.userId);
    jest
      .spyOn(app.get(PolicyStateService), 'readAccessContext')
      .mockRejectedValueOnce(new Error('down'));

    const res = await getNote('n1', accessCookie(user.access));

    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual(UNAVAILABLE);
    expect(
      hasLine('"event":"access.unavailable"', '"dependency":"rbac_version"'),
    ).toBe(true);
    expect(probeCalls.count).toBe(0);
  });

  it('unmarked route → 503 route_configuration; GET /health/ready → 503 { status: error, failing: [route_configuration] }', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/probe/unmarked',
      headers: { cookie: admin.cookie },
    });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toEqual(UNAVAILABLE);
    expect(
      hasLine(
        '"event":"access.unavailable"',
        '"dependency":"route_configuration"',
        '"operation":"ProbeController.unmarked"',
      ),
    ).toBe(true);

    const ready = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(ready.statusCode).toBe(503);
    expect(ready.json()).toEqual({
      status: 'error',
      failing: ['route_configuration'],
    });
  });

  it('public routes ignore a garbage access cookie', async () => {
    const garbage = accessCookie('garbage.not.jwt');

    const health = await app.inject({
      method: 'GET',
      url: '/health',
      headers: garbage,
    });
    const logout = await jsonPost(app)('/auth/logout', undefined, garbage);

    expect(health.statusCode).toBe(200);
    expect(logout.statusCode).toBe(204);
    expect(logs.some((l) => l.includes('"event":"access.'))).toBe(false);
  });

  it('receipt: Deletion-Receipt header → 200 { branch: receipt } without a cookie; no header + no cookie → 401; no header + user without users:delete → 403; admin → 200 { branch: session }', async () => {
    const receipt = (headers: Record<string, string> = {}) =>
      app.inject({ method: 'GET', url: '/probe/receipt', headers });

    const withReceipt = await receipt({ 'deletion-receipt': 'opaque' });
    expect(withReceipt.statusCode).toBe(200);
    expect(withReceipt.json()).toEqual({ branch: 'receipt' });
    expect(probeCalls.count).toBe(1);

    const anonymous = await receipt();
    expect(anonymous.statusCode).toBe(401);
    expect(anonymous.json()).toEqual(INVALID_SESSION);
    expect(probeCalls.count).toBe(1);

    const user = await session('nodelete@example.com');
    const strip = await adminSend(
      'PUT',
      `/admin/rbac/users/${user.userId}/roles`,
      { roleIds: [] },
    );
    expect(strip.statusCode).toBe(200);
    const denied = await receipt(accessCookie(user.access));
    expect(denied.statusCode).toBe(403);
    expect(denied.json()).toEqual(PERMISSION_DENIED);
    expect(probeCalls.count).toBe(1);

    const asAdmin = await receipt({ cookie: admin.cookie });
    expect(asAdmin.statusCode).toBe(200);
    expect(asAdmin.json()).toEqual({ branch: 'session' });
  });

  it('preflight to a protected route needs no cookie', async () => {
    const res = await app.inject({
      method: 'OPTIONS',
      url: '/probe/notes',
      headers: {
        origin: FRONTEND_ORIGIN,
        'access-control-request-method': 'POST',
      },
    });

    expect(res.statusCode).toBe(204);
    expect(res.headers['access-control-allow-origin']).toBe(FRONTEND_ORIGIN);
    expect(res.headers['access-control-allow-credentials']).toBe('true');
    expect(logs.some((l) => l.includes('"event":"access.'))).toBe(false);
    expect(probeCalls.count).toBe(0);
  });

  it('refresh contract for the client: 401 → refresh 204 → retry 200; refresh while the user lookup fails → 503 without clearing the session', async () => {
    const user = await session('refresher@example.com');
    await grantNotes('user', ['read']);
    probeNotes.set('n1', user.userId);
    const now = Math.floor(Date.now() / 1000);
    const stale = sign(
      claimsFor(user.userId, { iat: now - 7200, exp: now - 3600 }),
    );
    const refresh = () =>
      jsonPost(app)('/auth/refresh', undefined, {
        cookie: `refresh_token=${user.refresh}`,
      });

    const first = await getNote('n1', accessCookie(stale));
    expect(first.statusCode).toBe(401);
    expect(first.json()).toEqual(INVALID_SESSION);
    expect(probeCalls.count).toBe(0);

    const refreshed = await refresh();
    expect(refreshed.statusCode).toBe(204);
    const fresh = track(cookieValue(refreshed, 'access_token'));
    track(cookieValue(refreshed, 'refresh_token'));

    const retried = await getNote('n1', accessCookie(fresh));
    expect(retried.statusCode).toBe(200);
    expect(retried.json()).toEqual({ id: 'n1' });

    jest
      .spyOn(app.get(UsersService), 'findStatusById')
      .mockRejectedValueOnce(new Error('down'));
    const failed = await refresh();
    expect(failed.statusCode).toBe(503);
    expect(failed.json()).toEqual({
      statusCode: 503,
      code: 'service_unavailable',
      message: 'Service temporarily unavailable',
    });
    expect(failed.headers['set-cookie']).toBeUndefined();
  });

  // Keep last: it checks the lines of every test above.
  it('log hygiene: no captured line contains a token issued in the suite, access_token= or set-cookie', () => {
    const lines = [...allLogs, ...logs];
    expect(lines.length).toBeGreaterThan(0);
    expect(tokens.size).toBeGreaterThan(0);
    for (const line of lines) {
      for (const token of tokens) expect(line).not.toContain(token);
      expect(line).not.toContain('access_token=');
      expect(line.toLowerCase()).not.toContain('set-cookie');
    }
  });
});
