import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { runInTransaction } from 'typeorm-transactional';

import { ConfigService } from '@/core/config/config.service';
import { UsersService } from '@/modules/users/users.service';

import { GrantAction } from './entities/grant-action.entity';
import { Grant } from './entities/grant.entity';
import { PermissionAction } from './entities/permission-action.entity';
import { Permission } from './entities/permission.entity';
import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { PolicyStateService } from './policy-state.service';
import { RbacAuditService } from './rbac-audit.service';
import {
  ADMIN_ROLE,
  MANAGE_ACTION,
  RBAC_PERMISSION,
  USER_ROLE,
  USER_ROLE_ACTIONS,
  USERS_ACTIONS,
  USERS_PERMISSION,
} from './rbac.constants';

export type BootstrapOutcome = 'bootstrapped' | 'skipped';

/** Rows per `user_roles` INSERT (2 bind parameters each). */
const INSERT_CHUNK_SIZE = 1000;

/**
 * One-time bootstrap of an empty RBAC policy (spec §1.1, plan A1/A2/A4).
 * Runs at startup; `PolicyService` awaits `ready` before its first snapshot
 * load, so the app starts with the bootstrapped policy already in memory, and
 * a failed bootstrap aborts startup. No HTTP route.
 */
@Injectable()
export class RbacBootstrapService implements OnModuleInit {
  private readonly logger = new Logger('RbacBootstrap');
  private settle!: { resolve: () => void; reject: (err: unknown) => void };
  /**
   * Settles when `onModuleInit` finishes: resolved on success, rejected on
   * failure. `PolicyService` awaits it, so both must stay in the same module:
   * Nest runs one module's `onModuleInit` hooks together, but different
   * modules' hooks one after another, and the wait would then hang.
   */
  readonly ready: Promise<void>;

  constructor(
    private readonly state: PolicyStateService,
    private readonly audit: RbacAuditService,
    private readonly users: UsersService,
    private readonly config: ConfigService,
    @InjectRepository(Role) private readonly roles: Repository<Role>,
    @InjectRepository(Permission)
    private readonly permissions: Repository<Permission>,
    @InjectRepository(PermissionAction)
    private readonly permissionActions: Repository<PermissionAction>,
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(GrantAction)
    private readonly grantActions: Repository<GrantAction>,
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
  ) {
    this.ready = new Promise<void>((resolve, reject) => {
      this.settle = { resolve, reject };
    });
    // The failure is rethrown by onModuleInit; this only keeps the promise handled.
    this.ready.catch(() => undefined);
  }

  async onModuleInit(): Promise<void> {
    try {
      await this.run(this.config.get('RBAC_BOOTSTRAP_ADMIN_USER_ID') ?? '');
      this.settle.resolve();
    } catch (err) {
      this.settle.reject(err);
      throw err;
    }
  }

  /**
   * Creates the catalog and the initial role assignments when the policy is
   * empty; otherwise changes nothing. One transaction, under the policy lock.
   * @throws Error when `adminUserId` names no user, or no admin would result.
   */
  async run(adminUserId: string): Promise<BootstrapOutcome> {
    const policyVersion = await runInTransaction(
      async (): Promise<number | null> => {
        await this.state.lock();
        if (!(await this.state.isEmpty())) {
          this.logger.log('RBAC policy is not empty; bootstrap skipped');
          return null;
        }
        if (adminUserId === '') {
          this.logger.warn(
            'RBAC_BOOTSTRAP_ADMIN_USER_ID is empty; bootstrap skipped, the policy stays empty and every protected route is denied',
          );
          return null;
        }
        const admin = await this.users.findById(adminUserId);
        if (admin === null) {
          throw new Error(
            'RBAC_BOOTSTRAP_ADMIN_USER_ID does not name an existing user',
          );
        }

        const { adminRoleId, userRoleId } = await this.createCatalog();
        // The stored id, not the env value: it may differ in case.
        await this.assignRoles(admin.id, adminRoleId, userRoleId);

        if (!(await this.state.adminExists())) {
          throw new Error('RBAC bootstrap left no user with rbac@manage');
        }
        return this.state.bump();
      },
    );
    if (policyVersion === null) return 'skipped';

    this.audit.adminChange({
      actorUserId: 'system',
      operation: 'bootstrap',
      entityType: 'policy',
      entityId: 'rbac',
      policyVersion,
    });
    return 'bootstrapped';
  }

  /** A4: `rbac`/`users` permissions, `admin` with all actions on both, `user` with own-profile actions. */
  private async createCatalog(): Promise<{
    adminRoleId: string;
    userRoleId: string;
  }> {
    const rbac = await this.permissions.save({
      name: RBAC_PERMISSION,
      description: null,
    });
    const users = await this.permissions.save({
      name: USERS_PERMISSION,
      description: null,
    });
    await this.permissionActions.insert([
      { permissionId: rbac.id, name: MANAGE_ACTION },
      ...USERS_ACTIONS.map((name) => ({ permissionId: users.id, name })),
    ]);

    const admin = await this.roles.save({
      name: ADMIN_ROLE,
      description: null,
    });
    const user = await this.roles.save({ name: USER_ROLE, description: null });

    await this.grants.save({
      roleId: admin.id,
      permissionId: rbac.id,
      allActions: true,
    });
    await this.grants.save({
      roleId: admin.id,
      permissionId: users.id,
      allActions: true,
    });
    const userGrant = await this.grants.save({
      roleId: user.id,
      permissionId: users.id,
      allActions: false,
    });
    await this.grantActions.insert(
      USER_ROLE_ACTIONS.map((action) => ({ grantId: userGrant.id, action })),
    );

    return { adminRoleId: admin.id, userRoleId: user.id };
  }

  /** `admin` for the admin; `user` for every other active user without roles. */
  private async assignRoles(
    adminUserId: string,
    adminRoleId: string,
    userRoleId: string,
  ): Promise<void> {
    // Defensive: an empty policy has no roles, so no user_roles rows (FK).
    const withRoles = new Set(
      (await this.userRoles.find({ select: { userId: true } })).map(
        (r) => r.userId,
      ),
    );
    const members = (await this.users.listActiveIds()).filter(
      (id) => id !== adminUserId && !withRoles.has(id),
    );
    const rows = [
      { userId: adminUserId, roleId: adminRoleId },
      ...members.map((userId) => ({ userId, roleId: userRoleId })),
    ];
    // Chunks keep each INSERT well below Postgres's 65535 bind parameters.
    for (let i = 0; i < rows.length; i += INSERT_CHUNK_SIZE) {
      await this.userRoles.insert(rows.slice(i, i + INSERT_CHUNK_SIZE));
    }
  }
}
