import { Injectable } from '@nestjs/common';
import { InjectDataSource, InjectRepository } from '@nestjs/typeorm';
import { DataSource, EntityManager, Repository } from 'typeorm';

import { PolicyState } from './entities/policy-state.entity';
import {
  MANAGE_ACTION,
  POLICY_STATE_ID,
  RBAC_PERMISSION,
} from './rbac.constants';
import { PolicyRows } from './rbac.types';

export interface AccessContext {
  version: number;
  roleIds: string[];
}

/**
 * SQL around `rbac_policy_state`. Everything except `loadRows` goes through
 * the repository, so it joins the caller's `typeorm-transactional`
 * transaction; `loadRows` runs its own REPEATABLE READ read transaction.
 */
@Injectable()
export class PolicyStateService {
  constructor(
    @InjectRepository(PolicyState)
    private readonly state: Repository<PolicyState>,
    @InjectDataSource() private readonly dataSource: DataSource,
  ) {}

  /** `SELECT … FOR UPDATE` on the state row; must run inside a transaction. */
  async lock(): Promise<number> {
    const row = await this.state
      .createQueryBuilder('s')
      .setLock('pessimistic_write')
      .where('s.id = :id', { id: POLICY_STATE_ID })
      .getOne();
    if (!row) throw new Error('rbac_policy_state row is missing');
    return row.version;
  }

  /** `version + 1`; returns the new version. */
  async bump(): Promise<number> {
    const result = await this.state
      .createQueryBuilder()
      .update(PolicyState)
      .set({ version: () => 'version + 1' })
      .where('id = :id', { id: POLICY_STATE_ID })
      .returning('version')
      .execute();
    const rows = result.raw as { version: number }[];
    if (rows.length !== 1) throw new Error('rbac_policy_state row is missing');
    return rows[0].version;
  }

  /** Policy version and the user's role ids, in one statement (one snapshot). */
  async readAccessContext(userId: string): Promise<AccessContext> {
    const rows: { version: number | null; role_ids: string[] }[] =
      await this.state.query(
        `SELECT (SELECT version FROM rbac_policy_state WHERE id = $1) AS version,
                ARRAY(SELECT role_id FROM user_roles WHERE user_id = $2)::text[] AS role_ids`,
        [POLICY_STATE_ID, userId],
      );
    const row = rows[0];
    if (!row || row.version === null) {
      throw new Error('rbac_policy_state row is missing');
    }
    return { version: row.version, roleIds: row.role_ids };
  }

  /** The whole policy as of one REPEATABLE READ snapshot, version first. */
  loadRows(): Promise<PolicyRows> {
    return this.dataSource.transaction(
      'REPEATABLE READ',
      async (m: EntityManager): Promise<PolicyRows> => {
        const state: { version: number }[] = await m.query(
          'SELECT version FROM rbac_policy_state WHERE id = $1',
          [POLICY_STATE_ID],
        );
        if (state.length !== 1) {
          throw new Error('rbac_policy_state row is missing');
        }
        const roles: { id: string }[] = await m.query('SELECT id FROM roles');
        const permissions: PolicyRows['permissions'] = await m.query(
          'SELECT id, name FROM permissions',
        );
        const permissionActions: PolicyRows['permissionActions'] =
          await m.query(
            'SELECT permission_id AS "permissionId", name FROM permission_actions',
          );
        const grants: PolicyRows['grants'] = await m.query(
          `SELECT id, role_id AS "roleId", permission_id AS "permissionId",
                  all_actions AS "allActions"
             FROM role_grants`,
        );
        const grantActions: PolicyRows['grantActions'] = await m.query(
          'SELECT grant_id AS "grantId", action FROM role_grant_actions',
        );
        return {
          version: state[0].version,
          roleIds: roles.map((r) => r.id),
          permissions,
          permissionActions,
          grants,
          grantActions,
        };
      },
    );
  }

  /** A10: some user holds a role whose grant covers `rbac@manage`. */
  async adminExists(): Promise<boolean> {
    const rows: { exists: boolean }[] = await this.state.query(
      `SELECT EXISTS (
         SELECT 1
           FROM user_roles ur
           JOIN role_grants g ON g.role_id = ur.role_id
           JOIN permissions p ON p.id = g.permission_id AND p.name = $1
           JOIN permission_actions pa ON pa.permission_id = p.id AND pa.name = $2
          WHERE g.all_actions
             OR EXISTS (SELECT 1 FROM role_grant_actions ga
                         WHERE ga.grant_id = g.id AND ga.action = $2)
       ) AS "exists"`,
      [RBAC_PERMISSION, MANAGE_ACTION],
    );
    return rows[0].exists;
  }

  /** A1: no roles, no permissions and no grants. */
  async isEmpty(): Promise<boolean> {
    const rows: { empty: boolean }[] = await this.state.query(
      `SELECT NOT EXISTS (SELECT 1 FROM roles)
          AND NOT EXISTS (SELECT 1 FROM permissions)
          AND NOT EXISTS (SELECT 1 FROM role_grants) AS empty`,
    );
    return rows[0].empty;
  }
}
