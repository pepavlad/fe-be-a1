import { NestFastifyApplication } from '@nestjs/platform-fastify';
import { DataSource } from 'typeorm';

import { createE2eApp, truncateAll } from '../utils/e2e-app';
import { insertRole, resetRbac, createSession } from '../utils/rbac.fixture';

describe('RBAC schema (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;

  beforeAll(async () => {
    ({ app, dataSource } = await createE2eApp({
      mailer: { send: () => Promise.resolve() },
    }));
  });

  afterAll(async () => {
    await app?.close();
  });

  beforeEach(async () => {
    await truncateAll(dataSource);
    await resetRbac(dataSource);
  });

  it('policy state starts as a single row', async () => {
    const rows = await dataSource.query<{ id: number; version: number }[]>(
      'SELECT id, version FROM rbac_policy_state',
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].id).toBe(1);

    await expect(
      dataSource.query(
        'INSERT INTO rbac_policy_state (id, version) VALUES (2, 0)',
      ),
    ).rejects.toMatchObject({ code: '23514' });
  });

  it('a duplicate role name is rejected by the database', async () => {
    await insertRole(dataSource, 'editor');
    await expect(insertRole(dataSource, 'editor')).rejects.toMatchObject({
      code: '23505',
    });
  });

  // ON DELETE RESTRICT raises restrict_violation (23001); only NO ACTION raises 23503.
  it('deleting a role in use is restricted', async () => {
    const { userId } = await createSession(app, 'rbac-user@example.com');
    const roleId = await insertRole(dataSource, 'editor');
    await dataSource.query(
      'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)',
      [userId, roleId],
    );
    await expect(
      dataSource.query('DELETE FROM roles WHERE id = $1', [roleId]),
    ).rejects.toMatchObject({ code: '23001' });
  });
});
