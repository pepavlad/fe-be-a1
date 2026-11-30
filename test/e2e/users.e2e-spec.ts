/**
 * GET /users/:userId and /users/:userId/photo over HTTP: the global guard
 * (401 → 403, with the `read_any` foreign check), then validation (400), the
 * lookup (404), storage (503), the per-actor limit (429) and the audit lines.
 */
import { randomUUID } from 'crypto';
import { NestFastifyApplication } from '@nestjs/platform-fastify';
import { DataSource } from 'typeorm';

import { UsersService } from '@/modules/users/users.service';

import { captureLogs, createE2eApp, truncateAll } from '../utils/e2e-app';
import {
  bootstrapWithAdmin,
  createSession,
  grantRole,
  insertGrant,
  insertRole,
  resetRbac,
} from '../utils/rbac.fixture';
import {
  clearPhotos,
  clearRoles,
  putPhoto,
  setProfile,
  WEBP_BYTES,
} from '../utils/users.fixture';

const BASE_URL = 'https://api.example.test';
const PROFILE_KEYS = [
  'createdAt',
  'displayName',
  'email',
  'id',
  'photoUrl',
  'status',
  'updatedAt',
];
/** Distinctive enough that a leak into a body or a log line cannot be a coincidence. */
const SECRET_KEY = 'vault-zq81/photos/key-7f3a9c2e-only-in-db.webp';

const PERMISSION_DENIED = {
  statusCode: 403,
  code: 'permission_denied',
  message: 'Forbidden',
};
const NOT_FOUND = { statusCode: 404, code: 'not_found', message: 'Not Found' };
const SERVICE_UNAVAILABLE = {
  statusCode: 503,
  code: 'service_unavailable',
  message: 'Service temporarily unavailable',
};
const INVALID_SESSION = {
  statusCode: 401,
  code: 'invalid_session',
  message: 'Invalid session',
};

interface Actor {
  userId: string;
  cookie: string;
}

describe('Users profile read (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let logs: string[];
  let reader: Actor;
  let auditor: Actor;
  let noread: Actor;

  const get = (url: string, actor?: Actor) =>
    app.inject({
      method: 'GET',
      url,
      headers: actor === undefined ? {} : { cookie: actor.cookie },
    });
  const profile = (id: string, actor?: Actor) => get(`/users/${id}`, actor);
  const photo = (id: string, actor?: Actor) => get(`/users/${id}/photo`, actor);

  beforeAll(async () => {
    captureLogs([]);
    ({ app, dataSource } = await createE2eApp({
      mailer: { send: () => Promise.resolve() },
    }));
    jest.restoreAllMocks();
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    logs = [];
    captureLogs(logs);
    await truncateAll(dataSource);
    await resetRbac(dataSource);
    await clearPhotos();
    await bootstrapWithAdmin(app, dataSource);

    reader = await createSession(app, 'Reader@Example.com');

    auditor = await createSession(app, 'auditor@example.com');
    await insertRole(dataSource, 'auditor');
    await insertGrant(dataSource, {
      role: 'auditor',
      permission: 'users',
      actions: ['read', 'read_any'],
    });
    await grantRole(dataSource, auditor.userId, 'auditor');

    noread = await createSession(app, 'noread@example.com');
    await insertRole(dataSource, 'noread');
    await insertGrant(dataSource, {
      role: 'noread',
      permission: 'users',
      actions: ['update'],
    });
    await clearRoles(dataSource, noread.userId);
    await grantRole(dataSource, noread.userId, 'noread');

    logs.splice(0);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('self: reader reads its own profile with exactly the 7 keys', async () => {
    const res = await profile(reader.userId, reader);

    expect(res.statusCode).toBe(200);
    const body = res.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual(PROFILE_KEYS);
    expect(body).toMatchObject({
      id: reader.userId,
      email: 'reader@example.com',
      displayName: null,
      photoUrl: null,
      status: 'active',
    });
    expect(new Date(body.createdAt as string).toISOString()).toBe(
      body.createdAt,
    );
    expect(new Date(body.updatedAt as string).toISOString()).toBe(
      body.updatedAt,
    );
  });

  it('foreign: auditor reads reader with the same key set', async () => {
    const res = await profile(reader.userId, auditor);

    expect(res.statusCode).toBe(200);
    const body = res.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual(PROFILE_KEYS);
    expect(body.id).toBe(reader.userId);
    expect(body.email).toBe('reader@example.com');
  });

  it('no users@read is 403 before lookup', async () => {
    const spy = jest.spyOn(app.get(UsersService), 'findProfileById');
    const photoSpy = jest.spyOn(app.get(UsersService), 'findPhotoById');

    for (const id of [noread.userId, reader.userId, randomUUID(), 'a b']) {
      const url = `/users/${encodeURIComponent(id)}`;
      const res = await get(url, noread);
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual(PERMISSION_DENIED);
      const pic = await get(`${url}/photo`, noread);
      expect(pic.statusCode).toBe(403);
      expect(pic.json()).toEqual(PERMISSION_DENIED);
    }
    expect(spy).not.toHaveBeenCalled();
    expect(photoSpy).not.toHaveBeenCalled();
  });

  it('no read_any is 403 before lookup, for the profile and the photo', async () => {
    const spy = jest.spyOn(app.get(UsersService), 'findProfileById');
    const photoSpy = jest.spyOn(app.get(UsersService), 'findPhotoById');

    for (const id of [auditor.userId, randomUUID(), 'abc']) {
      const res = await profile(id, reader);
      expect(res.statusCode).toBe(403);
      expect(res.json()).toEqual(PERMISSION_DENIED);

      const pic = await photo(id, reader);
      expect(pic.statusCode).toBe(403);
      expect(pic.json()).toEqual(PERMISSION_DENIED);
    }
    expect(spy).not.toHaveBeenCalled();
    expect(photoSpy).not.toHaveBeenCalled();
    expect(
      logs.some(
        (l) =>
          l.includes('"event":"access.denied"') &&
          l.includes('"action":"read_any"'),
      ),
    ).toBe(true);
  });

  it('uppercase own id is foreign', async () => {
    const denied = await profile(reader.userId.toUpperCase(), reader);
    expect(denied.statusCode).toBe(403);
    expect(denied.json()).toEqual(PERMISSION_DENIED);

    const allowed = await profile(auditor.userId.toUpperCase(), auditor);
    expect(allowed.statusCode).toBe(200);
    expect(allowed.json<{ id: string }>().id).toBe(auditor.userId);
  });

  it('missing target is 404 after allowed lookup', async () => {
    for (const id of [randomUUID(), 'abc']) {
      const res = await profile(id, auditor);
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual(NOT_FOUND);

      const pic = await photo(id, auditor);
      expect(pic.statusCode).toBe(404);
      expect(pic.json()).toEqual(NOT_FOUND);
    }
  });

  it('malformed id after authorization is 400; without a cookie 401', async () => {
    const res = await profile('a.b', auditor);
    expect(res.statusCode).toBe(400);
    expect(res.json<{ statusCode: number }>().statusCode).toBe(400);

    const anonymous = await profile('a.b');
    expect(anonymous.statusCode).toBe(401);
    expect(anonymous.json()).toEqual(INVALID_SESSION);
  });

  it.each([
    ['pending', true],
    ['active', true],
    ['blocked', true],
    ['deleting', false],
    ['deleted', false],
  ])('all five statuses are visible: %s', async (status, hasUrl) => {
    await setProfile(dataSource, reader.userId, {
      status,
      photoKey: `p/${reader.userId}.webp`,
    });

    const res = await profile(reader.userId, auditor);

    expect(res.statusCode).toBe(200);
    const body = res.json<{ status: string; photoUrl: string | null }>();
    expect(body.status).toBe(status);
    expect(body.photoUrl).toBe(
      hasUrl ? `${BASE_URL}/users/${reader.userId}/photo` : null,
    );
  });

  it('non-active actor is 401', async () => {
    await setProfile(dataSource, reader.userId, { status: 'blocked' });

    const res = await profile(reader.userId, reader);

    expect(res.statusCode).toBe(401);
    expect(res.json()).toEqual(INVALID_SESSION);
  });

  describe('long ids', () => {
    it.each([
      ['profile', profile],
      ['photo', photo],
    ])(
      '%s: 128 chars is 404, 129 is 400, no cookie is 401',
      async (_n, call) => {
        expect((await call('a'.repeat(128), auditor)).statusCode).toBe(404);
        expect((await call('a'.repeat(129), auditor)).statusCode).toBe(400);
        expect((await call('a'.repeat(128))).statusCode).toBe(401);
      },
    );
  });

  describe('photo', () => {
    it('serves the stored bytes with the fixed headers', async () => {
      const key = `p/${reader.userId}.webp`;
      await putPhoto(key, WEBP_BYTES);
      await setProfile(dataSource, reader.userId, { photoKey: key });
      const { photoUrl } = (await profile(reader.userId, auditor)).json<{
        photoUrl: string;
      }>();
      const path = new URL(photoUrl).pathname;

      for (const actor of [auditor, reader]) {
        const res = await get(path, actor);
        expect(res.statusCode).toBe(200);
        expect(res.rawPayload.equals(WEBP_BYTES)).toBe(true);
        expect(res.headers['content-type']).toBe('image/webp');
        expect(res.headers['x-content-type-options']).toBe('nosniff');
        expect(res.headers['cache-control']).toBe('private, max-age=300');
      }
    });

    it('no key is 404', async () => {
      const res = await photo(reader.userId, auditor);
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual(NOT_FOUND);
      expect(res.headers['cache-control'] ?? '').not.toContain('max-age=300');
      expect(res.headers['x-content-type-options']).toBeUndefined();
    });

    it('a deleting user with a key is 404', async () => {
      const key = `p/${reader.userId}.webp`;
      await putPhoto(key, WEBP_BYTES);
      await setProfile(dataSource, reader.userId, {
        status: 'deleting',
        photoKey: key,
      });

      const res = await photo(reader.userId, auditor);
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual(NOT_FOUND);
    });

    it('a key without an object is 503 and the body never carries the key', async () => {
      await setProfile(dataSource, reader.userId, { photoKey: SECRET_KEY });

      const res = await photo(reader.userId, auditor);

      expect(res.statusCode).toBe(503);
      expect(res.json()).toEqual(SERVICE_UNAVAILABLE);
      expect(res.headers['cache-control'] ?? '').not.toContain('max-age=300');
      expect(res.body).not.toContain(SECRET_KEY);
      expect(res.body).not.toContain('key-7f3a9c2e');
      expect(res.body).not.toContain(process.env.OBJECT_STORAGE_LOCAL_DIR);
    });
  });

  it('profile response never leaks internals', async () => {
    await putPhoto(SECRET_KEY, WEBP_BYTES);
    await setProfile(dataSource, reader.userId, {
      displayName: 'Reader Display',
      photoKey: SECRET_KEY,
    });

    for (const actor of [reader, auditor]) {
      const res = await profile(reader.userId, actor);
      expect(res.statusCode).toBe(200);
      for (const needle of [
        'photo_key',
        'photoKey',
        SECRET_KEY,
        'password',
        'passwordHash',
        'roles',
      ]) {
        expect(res.body).not.toContain(needle);
      }
    }
  });

  it('logs: users.read lines are JSON and carry no profile data', async () => {
    const email = 'reader@example.com';
    const displayName = 'Zelda Unique-Display';
    await setProfile(dataSource, reader.userId, {
      displayName,
      photoKey: SECRET_KEY,
    });
    const photoUrl = `${BASE_URL}/users/${reader.userId}/photo`;

    const ok = await profile(reader.userId, auditor);
    expect(ok.statusCode).toBe(200);
    expect(ok.json<{ photoUrl: string }>().photoUrl).toBe(photoUrl);
    expect((await profile(randomUUID(), auditor)).statusCode).toBe(404);
    expect((await photo(reader.userId, auditor)).statusCode).toBe(503);

    const audit = logs.filter((l) => l.includes('"event":"users.read"'));
    const parsed = audit.map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(parsed.map((p) => p.result)).toEqual([
      'success',
      'not_found',
      'inconsistent',
    ]);
    expect(parsed[2]).toMatchObject({
      outcome: 'failure',
      actorUserId: auditor.userId,
      operation: 'photo',
      scope: 'foreign',
      targetUserId: reader.userId,
      dependency: 'storage',
    });

    expect(logs.length).toBeGreaterThan(0);
    for (const line of logs) {
      expect(line).not.toContain(email);
      expect(line).not.toContain(displayName);
      expect(line).not.toContain(SECRET_KEY);
      expect(line).not.toContain('key-7f3a9c2e');
      expect(line).not.toContain(photoUrl);
    }
  });

  describe('rate limit', () => {
    it('60 foreign reads pass, the 61st is 429; self is a separate bucket', async () => {
      for (let i = 0; i < 60; i++) {
        const res =
          i % 2 === 0
            ? await profile(reader.userId, auditor)
            : await photo(reader.userId, auditor);
        expect([200, 404]).toContain(res.statusCode);
      }

      const limited = await profile(reader.userId, auditor);
      expect(limited.statusCode).toBe(429);
      expect(limited.headers['retry-after-users_read']).toBeDefined();
      expect((await photo(reader.userId, auditor)).statusCode).toBe(429);
      expect(
        logs.some(
          (l) =>
            l.includes('"event":"users.read"') &&
            l.includes('"result":"rate_limited"'),
        ),
      ).toBe(true);

      const self = await profile(auditor.userId, auditor);
      expect(self.statusCode).toBe(200);
    });

    it('403 does not consume the bucket', async () => {
      for (let i = 0; i < 70; i++) {
        const res = await profile(auditor.userId, reader);
        expect(res.statusCode).toBe(403);
      }

      expect((await profile(reader.userId, reader)).statusCode).toBe(200);

      // Had the 70 denials counted, the foreign bucket (60) would be spent.
      await grantRole(dataSource, reader.userId, 'auditor');
      expect((await profile(auditor.userId, reader)).statusCode).toBe(200);
    });
  });

  it('viewing writes nothing', async () => {
    const before = await dataSource.query<{ updated_at: Date }[]>(
      'SELECT updated_at FROM users WHERE id = $1',
      [reader.userId],
    );

    expect((await profile(reader.userId, reader)).statusCode).toBe(200);
    expect((await profile(reader.userId, auditor)).statusCode).toBe(200);
    expect((await photo(reader.userId, auditor)).statusCode).toBe(404);

    const after = await dataSource.query<{ updated_at: Date }[]>(
      'SELECT updated_at FROM users WHERE id = $1',
      [reader.userId],
    );
    expect(after[0].updated_at.toISOString()).toBe(
      before[0].updated_at.toISOString(),
    );
  });
});
