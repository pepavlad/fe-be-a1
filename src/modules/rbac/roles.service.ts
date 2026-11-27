import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { isUniqueViolation } from '@/modules/users/users.errors';

import { RoleDto } from './dto/role.dto';
import { Grant } from './entities/grant.entity';
import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { PolicyWriter } from './policy-writer.service';
import { InUseError, NameTakenError, NotFoundError } from './rbac.errors';
import { RoleView } from './rbac.types';

/** `restrict_violation` (ON DELETE RESTRICT) and `foreign_key_violation`. */
const FK_CODES = new Set(['23001', '23503']);

function isForeignKeyViolation(error: unknown): boolean {
  const code = (error as { driverError?: { code?: string } } | null)
    ?.driverError?.code;
  return code !== undefined && FK_CODES.has(code);
}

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
        const role = await this.saveOrConflict(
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
        const saved = await this.saveOrConflict(role);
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

  private async saveOrConflict(role: Role): Promise<Role> {
    try {
      return await this.roles.save(role);
    } catch (err) {
      if (isUniqueViolation(err)) throw new NameTakenError();
      throw err;
    }
  }
}
