import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';
import {
  runInTransaction,
  runOnTransactionCommit,
} from 'typeorm-transactional';

import { UsersService } from '@/modules/users/users.service';

import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { PolicyStateService } from './policy-state.service';
import { PolicyWriter } from './policy-writer.service';
import { RbacAuditService } from './rbac-audit.service';
import { USER_ROLE } from './rbac.constants';
import { NotFoundError } from './rbac.errors';
import { UserRolesView } from './rbac.types';

/**
 * Role assignments of a user (spec §1.3.5) and the default `user` role on
 * activation (spec §1.1). `assignUserRole` structurally satisfies
 * registration's `RoleAssigner`; RBAC does not import registration.
 * Lock order: the caller may hold the user row, this takes the policy-state
 * row; nothing in RBAC locks users, so the order never inverts.
 */
@Injectable()
export class UserRolesService {
  constructor(
    private readonly writer: PolicyWriter,
    private readonly state: PolicyStateService,
    private readonly audit: RbacAuditService,
    private readonly users: UsersService,
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
    @InjectRepository(Role) private readonly roles: Repository<Role>,
  ) {}

  /** @throws NotFoundError for an unknown user. */
  async get(userId: string): Promise<UserRolesView> {
    await this.assertUser(userId);
    return this.view(userId);
  }

  /**
   * Replaces the user's whole role set; `roleIds` must be unique (the DTO
   * guarantees it). `LastAdminError` comes from the writer.
   * @throws NotFoundError for an unknown user or any unknown role.
   */
  replace(
    actor: string,
    userId: string,
    roleIds: string[],
  ): Promise<UserRolesView> {
    return this.writer.mutate(
      {
        actorUserId: actor,
        operation: 'user_roles.replace',
        entityType: 'user_roles',
      },
      async () => {
        await this.assertUser(userId);
        if (
          roleIds.length > 0 &&
          (await this.roles.countBy({ id: In(roleIds) })) !== roleIds.length
        ) {
          throw new NotFoundError();
        }
        await this.userRoles.delete({ userId });
        if (roleIds.length > 0) {
          await this.userRoles.insert(
            roleIds.map((roleId) => ({ userId, roleId })),
          );
        }
        return {
          result: { userId, roleIds: [...roleIds].sort() },
          entityId: userId,
        };
      },
    );
  }

  /**
   * Gives an activated user the `user` role unless they already have it.
   * Joins the caller's transaction (activation), so the role commits or rolls
   * back with the status change. Only adds, so no last-admin check. Without a
   * `user` role (policy not bootstrapped) it warns and assigns nothing.
   */
  assignUserRole(userId: string): Promise<void> {
    return runInTransaction(async () => {
      await this.state.lock();
      const role = await this.roles.findOneBy({ name: USER_ROLE });
      if (role === null) {
        this.audit.defaultRoleMissing(userId);
        return;
      }
      const inserted = await this.userRoles
        .createQueryBuilder()
        .insert()
        .into(UserRole)
        .values({ userId, roleId: role.id })
        .orIgnore()
        .returning('user_id')
        .execute();
      if ((inserted.raw as unknown[]).length === 0) return;

      const version = await this.state.bump();
      runOnTransactionCommit(() =>
        this.audit.policyVersionChanged(version, 'default_role'),
      );
    });
  }

  private async assertUser(userId: string): Promise<void> {
    if ((await this.users.findById(userId)) === null) {
      throw new NotFoundError();
    }
  }

  private async view(userId: string): Promise<UserRolesView> {
    const rows = await this.userRoles.find({
      select: { roleId: true },
      where: { userId },
    });
    return { userId, roleIds: rows.map((r) => r.roleId).sort() };
  }
}
