import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { RoleDto } from './dto/role.dto';
import { Grant } from './entities/grant.entity';
import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { PolicyWriter } from './policy-writer.service';
import {
  InUseError,
  isForeignKeyViolation,
  NotFoundError,
} from './rbac.errors';
import { saveOrNameTaken } from './rbac.persistence';
import { RoleView } from './rbac.types';

function toView(role: Role): RoleView {
  return {
    id: role.id,
    name: role.name,
    description: role.description,
    createdAt: role.createdAt,
    updatedAt: role.updatedAt,
  };
}

/** Roles admin (spec §1.3.2). Every write goes through `PolicyWriter`. */
@Injectable()
export class RolesService {
  constructor(
    private readonly writer: PolicyWriter,
    @InjectRepository(Role) private readonly roles: Repository<Role>,
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
  ) {}

  async list(): Promise<RoleView[]> {
    return (await this.roles.find({ order: { name: 'ASC' } })).map(toView);
  }

  /** @throws NameTakenError */
  create(actor: string, dto: RoleDto): Promise<RoleView> {
    return this.writer.mutate(
      { actorUserId: actor, operation: 'role.create', entityType: 'role' },
      async () => {
        const role = await saveOrNameTaken(
          this.roles,
          this.roles.create({
            name: dto.name,
            description: dto.description ?? null,
          }),
        );
        return { result: toView(role), entityId: role.id };
      },
    );
  }

  /** Replaces name and description (a missing description becomes `null`). @throws NotFoundError, NameTakenError */
  replace(actor: string, id: string, dto: RoleDto): Promise<RoleView> {
    return this.writer.mutate(
      { actorUserId: actor, operation: 'role.replace', entityType: 'role' },
      async () => {
        const role = await this.roles.findOneBy({ id });
        if (role === null) throw new NotFoundError();
        role.name = dto.name;
        role.description = dto.description ?? null;
        const saved = await saveOrNameTaken(this.roles, role);
        return { result: toView(saved), entityId: id };
      },
    );
  }

  /** Only a role without grants and without users. @throws NotFoundError, InUseError */
  remove(actor: string, id: string): Promise<void> {
    return this.writer.mutate(
      { actorUserId: actor, operation: 'role.delete', entityType: 'role' },
      async () => {
        if ((await this.roles.findOneBy({ id })) === null) {
          throw new NotFoundError();
        }
        // Checked under the policy lock; the FK RESTRICT is the backstop.
        if (
          (await this.grants.existsBy({ roleId: id })) ||
          (await this.userRoles.existsBy({ roleId: id }))
        ) {
          throw new InUseError();
        }
        try {
          await this.roles.delete({ id });
        } catch (err) {
          if (isForeignKeyViolation(err)) throw new InUseError();
          throw err;
        }
        return { result: undefined, entityId: id };
      },
    );
  }
}
