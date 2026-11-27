import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';

import { isUniqueViolation } from '@/modules/users/users.errors';

import { PermissionDto } from './dto/permission.dto';
import { GrantAction } from './entities/grant-action.entity';
import { Grant } from './entities/grant.entity';
import { PermissionAction } from './entities/permission-action.entity';
import { Permission } from './entities/permission.entity';
import { PolicyWriter } from './policy-writer.service';
import {
  ActionInUseError,
  InUseError,
  NameTakenError,
  NotFoundError,
} from './rbac.errors';
import { PermissionView } from './rbac.types';

/** `restrict_violation` (ON DELETE RESTRICT) and `foreign_key_violation`. */
const FK_CODES = new Set(['23001', '23503']);

function isForeignKeyViolation(error: unknown): boolean {
  const code = (error as { driverError?: { code?: string } } | null)
    ?.driverError?.code;
  return code !== undefined && FK_CODES.has(code);
}

function toView(permission: Permission, actions: string[]): PermissionView {
  return {
    id: permission.id,
    name: permission.name,
    description: permission.description,
    actions: [...actions].sort(),
    createdAt: permission.createdAt,
    updatedAt: permission.updatedAt,
  };
}

/** Permissions admin (spec §1.3.3). Every write goes through `PolicyWriter`. */
@Injectable()
export class PermissionsService {
  constructor(
    private readonly writer: PolicyWriter,
    @InjectRepository(Permission)
    private readonly permissions: Repository<Permission>,
    @InjectRepository(PermissionAction)
    private readonly permissionActions: Repository<PermissionAction>,
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(GrantAction)
    private readonly grantActions: Repository<GrantAction>,
  ) {}

  async list(): Promise<PermissionView[]> {
    const [permissions, actions] = await Promise.all([
      this.permissions.find({ order: { name: 'ASC' } }),
      this.permissionActions.find(),
    ]);
    const byPermission = new Map<string, string[]>();
    for (const a of actions) {
      const names = byPermission.get(a.permissionId) ?? [];
      names.push(a.name);
      byPermission.set(a.permissionId, names);
    }
    return permissions.map((p) => toView(p, byPermission.get(p.id) ?? []));
  }

  /** @throws NameTakenError */
  create(actor: string, dto: PermissionDto): Promise<PermissionView> {
    return this.writer.mutate(
      {
        actorUserId: actor,
        operation: 'permission.create',
        entityType: 'permission',
      },
      async () => {
        const permission = await this.saveOrConflict(
          this.permissions.create({
            name: dto.name,
            description: dto.description ?? null,
          }),
        );
        await this.permissionActions.insert(
          dto.actions.map((name) => ({ permissionId: permission.id, name })),
        );
        return {
          result: toView(permission, dto.actions),
          entityId: permission.id,
        };
      },
    );
  }

  /**
   * Replaces name, description and the action set. Explicit grants block the
   * removal of their actions; all-actions grants need no rows.
   * @throws NotFoundError, NameTakenError, ActionInUseError
   */
  replace(
    actor: string,
    id: string,
    dto: PermissionDto,
  ): Promise<PermissionView> {
    return this.writer.mutate(
      {
        actorUserId: actor,
        operation: 'permission.replace',
        entityType: 'permission',
      },
      async () => {
        const permission = await this.permissions.findOneBy({ id });
        if (permission === null) throw new NotFoundError();

        const current = (
          await this.permissionActions.findBy({ permissionId: id })
        ).map((a) => a.name);
        const wanted = new Set(dto.actions);
        const removed = current.filter((a) => !wanted.has(a));
        const added = dto.actions.filter((a) => !current.includes(a));

        if (removed.length > 0) {
          const grantIds = (await this.grants.findBy({ permissionId: id })).map(
            (g) => g.id,
          );
          if (
            grantIds.length > 0 &&
            (await this.grantActions.existsBy({
              grantId: In(grantIds),
              action: In(removed),
            }))
          ) {
            throw new ActionInUseError();
          }
          await this.permissionActions.delete({
            permissionId: id,
            name: In(removed),
          });
        }
        if (added.length > 0) {
          await this.permissionActions.insert(
            added.map((name) => ({ permissionId: id, name })),
          );
        }

        permission.name = dto.name;
        permission.description = dto.description ?? null;
        // Bump even when only the actions changed.
        permission.updatedAt = new Date();
        const saved = await this.saveOrConflict(permission);
        return { result: toView(saved, dto.actions), entityId: id };
      },
    );
  }

  /** Only a permission without grants. @throws NotFoundError, InUseError */
  remove(actor: string, id: string): Promise<void> {
    return this.writer.mutate(
      {
        actorUserId: actor,
        operation: 'permission.delete',
        entityType: 'permission',
      },
      async () => {
        if ((await this.permissions.findOneBy({ id })) === null) {
          throw new NotFoundError();
        }
        // Checked under the policy lock; the FK RESTRICT is the backstop.
        if (await this.grants.existsBy({ permissionId: id })) {
          throw new InUseError();
        }
        try {
          await this.permissions.delete({ id });
        } catch (err) {
          if (isForeignKeyViolation(err)) throw new InUseError();
          throw err;
        }
        return { result: undefined, entityId: id };
      },
    );
  }

  private async saveOrConflict(permission: Permission): Promise<Permission> {
    try {
      return await this.permissions.save(permission);
    } catch (err) {
      if (isUniqueViolation(err)) throw new NameTakenError();
      throw err;
    }
  }
}
