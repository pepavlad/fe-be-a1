import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { GrantDto } from './dto/grant.dto';
import { GrantAction } from './entities/grant-action.entity';
import { Grant } from './entities/grant.entity';
import { PermissionAction } from './entities/permission-action.entity';
import { Permission } from './entities/permission.entity';
import { Role } from './entities/role.entity';
import { PolicyWriter } from './policy-writer.service';
import {
  GrantExistsError,
  NotFoundError,
  UnknownActionError,
} from './rbac.errors';
import { saveOrConflict } from './rbac.persistence';
import { GrantView } from './rbac.types';

function toView(grant: Grant, actions: string[]): GrantView {
  return {
    id: grant.id,
    roleId: grant.roleId,
    permissionId: grant.permissionId,
    allActions: grant.allActions,
    actions: grant.allActions ? [] : [...actions].sort(),
    createdAt: grant.createdAt,
    updatedAt: grant.updatedAt,
  };
}

/** Grants admin (spec §1.3.4). Every write goes through `PolicyWriter`. */
@Injectable()
export class GrantsService {
  constructor(
    private readonly writer: PolicyWriter,
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(GrantAction)
    private readonly grantActions: Repository<GrantAction>,
    @InjectRepository(Role) private readonly roles: Repository<Role>,
    @InjectRepository(Permission)
    private readonly permissions: Repository<Permission>,
    @InjectRepository(PermissionAction)
    private readonly permissionActions: Repository<PermissionAction>,
  ) {}

  async list(): Promise<GrantView[]> {
    const [grants, actions] = await Promise.all([
      this.grants.find({ order: { createdAt: 'ASC', id: 'ASC' } }),
      this.grantActions.find(),
    ]);
    const byGrant = new Map<string, string[]>();
    for (const a of actions) {
      const names = byGrant.get(a.grantId) ?? [];
      names.push(a.action);
      byGrant.set(a.grantId, names);
    }
    return grants.map((g) => toView(g, byGrant.get(g.id) ?? []));
  }

  /** @throws NotFoundError, UnknownActionError, GrantExistsError */
  create(actor: string, dto: GrantDto): Promise<GrantView> {
    return this.writer.mutate(
      { actorUserId: actor, operation: 'grant.create', entityType: 'grant' },
      async () => {
        const actions = await this.validate(dto);
        await this.assertPairFree(dto, null);
        const grant = await saveOrConflict(
          this.grants,
          this.grants.create({
            roleId: dto.roleId,
            permissionId: dto.permissionId,
            allActions: actions.length === 0,
          }),
          () => new GrantExistsError(),
        );
        await this.writeActions(grant.id, actions);
        return { result: toView(grant, actions), entityId: grant.id };
      },
    );
  }

  /** Replaces role, permission and actions. @throws NotFoundError, UnknownActionError, GrantExistsError */
  replace(actor: string, id: string, dto: GrantDto): Promise<GrantView> {
    return this.writer.mutate(
      { actorUserId: actor, operation: 'grant.replace', entityType: 'grant' },
      async () => {
        const grant = await this.grants.findOneBy({ id });
        if (grant === null) throw new NotFoundError();
        const actions = await this.validate(dto);
        await this.assertPairFree(dto, id);

        grant.roleId = dto.roleId;
        grant.permissionId = dto.permissionId;
        grant.allActions = actions.length === 0;
        // Bump even when only the actions changed.
        grant.updatedAt = new Date();
        const saved = await saveOrConflict(
          this.grants,
          grant,
          () => new GrantExistsError(),
        );
        await this.grantActions.delete({ grantId: id });
        await this.writeActions(id, actions);
        return { result: toView(saved, actions), entityId: id };
      },
    );
  }

  /** @throws NotFoundError; `LastAdminError` comes from the writer. */
  remove(actor: string, id: string): Promise<void> {
    return this.writer.mutate(
      { actorUserId: actor, operation: 'grant.delete', entityType: 'grant' },
      async () => {
        if ((await this.grants.findOneBy({ id })) === null) {
          throw new NotFoundError();
        }
        await this.grants.delete({ id });
        return { result: undefined, entityId: id };
      },
    );
  }

  /** Role and permission exist, every action belongs to the permission. Returns the explicit actions (`[]` = all). */
  private async validate(dto: GrantDto): Promise<string[]> {
    if (
      !(await this.roles.existsBy({ id: dto.roleId })) ||
      !(await this.permissions.existsBy({ id: dto.permissionId }))
    ) {
      throw new NotFoundError();
    }
    const actions = dto.actions ?? [];
    if (actions.length > 0) {
      const known = new Set(
        (
          await this.permissionActions.findBy({
            permissionId: dto.permissionId,
          })
        ).map((a) => a.name),
      );
      if (!actions.every((a) => known.has(a))) throw new UnknownActionError();
    }
    return actions;
  }

  /** Checked under the policy lock; the unique constraint is the backstop. */
  private async assertPairFree(
    dto: GrantDto,
    selfId: string | null,
  ): Promise<void> {
    const existing = await this.grants.findOneBy({
      roleId: dto.roleId,
      permissionId: dto.permissionId,
    });
    if (existing !== null && existing.id !== selfId) {
      throw new GrantExistsError();
    }
  }

  private async writeActions(
    grantId: string,
    actions: string[],
  ): Promise<void> {
    if (actions.length === 0) return;
    await this.grantActions.insert(
      actions.map((action) => ({ grantId, action })),
    );
  }
}
