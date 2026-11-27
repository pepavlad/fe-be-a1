import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';

import { ActionListField } from '@/modules/rbac/dto/rbac-fields';
import { GrantDto } from '@/modules/rbac/dto/grant.dto';
import { PermissionDto } from '@/modules/rbac/dto/permission.dto';
import { RoleDto } from '@/modules/rbac/dto/role.dto';
import { UserRolesDto } from '@/modules/rbac/dto/user-roles.dto';

async function check<T extends object>(
  cls: new () => T,
  plain: unknown,
): Promise<{ value: T; errors: string[] }> {
  const value = plainToInstance(cls, plain);
  const errors = (await validate(value)).map((e) => e.property);
  return { value, errors };
}

class ActionsDto {
  @ActionListField({ optional: false })
  actions!: string[];
}

class OptionalActionsDto {
  @ActionListField({ optional: true })
  actions!: string[];
}

describe('RoleDto', () => {
  it("normalises ' Editor ' to 'editor'", async () => {
    const { value, errors } = await check(RoleDto, { name: ' Editor ' });
    expect(errors).toEqual([]);
    expect(value.name).toBe('editor');
  });

  it.each(['1abc', '', '   ', 'a'.repeat(65), 'a b', 'ünï'])(
    'rejects the name %j',
    async (name) => {
      expect((await check(RoleDto, { name })).errors).toEqual(['name']);
    },
  );

  it('accepts a 64-char name', async () => {
    expect((await check(RoleDto, { name: 'a'.repeat(64) })).errors).toEqual([]);
  });

  it.each([42, null, ['a'], { a: 1 }, undefined])(
    'rejects the non-string name %j',
    async (name) => {
      expect((await check(RoleDto, { name })).errors).toEqual(['name']);
    },
  );

  it('rejects a 501-char description, accepts 500', async () => {
    expect(
      (await check(RoleDto, { name: 'a', description: 'd'.repeat(501) }))
        .errors,
    ).toEqual(['description']);
    expect(
      (await check(RoleDto, { name: 'a', description: 'd'.repeat(500) }))
        .errors,
    ).toEqual([]);
  });

  it('stores a blank description as null and trims the rest', async () => {
    const blank = await check(RoleDto, { name: 'a', description: '  ' });
    expect(blank.errors).toEqual([]);
    expect(blank.value.description).toBeNull();
    const text = await check(RoleDto, { name: 'a', description: ' x ' });
    expect(text.value.description).toBe('x');
  });

  it('trims before measuring the description', async () => {
    const { errors } = await check(RoleDto, {
      name: 'a',
      description: ` ${'d'.repeat(500)} `,
    });
    expect(errors).toEqual([]);
  });

  it('accepts a missing or null description, rejects a non-string', async () => {
    expect((await check(RoleDto, { name: 'a' })).errors).toEqual([]);
    expect(
      (await check(RoleDto, { name: 'a', description: null })).errors,
    ).toEqual([]);
    expect(
      (await check(RoleDto, { name: 'a', description: 5 })).errors,
    ).toEqual(['description']);
  });
});

describe('ActionListField', () => {
  it('normalises each action', async () => {
    const { value, errors } = await check(ActionsDto, {
      actions: [' Read ', 'write'],
    });
    expect(errors).toEqual([]);
    expect(value.actions).toEqual(['read', 'write']);
  });

  it('rejects empty, duplicated, invalid, non-string and too many actions', async () => {
    for (const actions of [
      [],
      ['read', ' READ '],
      ['1x'],
      [5],
      'read',
      Array.from({ length: 65 }, (_, i) => `a${i}`),
    ]) {
      expect((await check(ActionsDto, { actions })).errors).toEqual([
        'actions',
      ]);
    }
  });

  it('allows 64 actions, and an empty list when optional', async () => {
    const many = Array.from({ length: 64 }, (_, i) => `a${i}`);
    expect((await check(ActionsDto, { actions: many })).errors).toEqual([]);
    expect((await check(OptionalActionsDto, { actions: [] })).errors).toEqual(
      [],
    );
  });
});

describe('PermissionDto', () => {
  it("normalises ' Read ' to 'read'", async () => {
    const { value, errors } = await check(PermissionDto, {
      name: ' Docs ',
      actions: [' Read '],
    });
    expect(errors).toEqual([]);
    expect(value.name).toBe('docs');
    expect(value.actions).toEqual(['read']);
  });

  it('rejects duplicate (after normalisation), empty and 65 actions', async () => {
    for (const actions of [
      ['Read', 'read'],
      [],
      Array.from({ length: 65 }, (_, i) => `a${i}`),
    ]) {
      expect(
        (await check(PermissionDto, { name: 'docs', actions })).errors,
      ).toEqual(['actions']);
    }
  });

  it('requires actions', async () => {
    expect((await check(PermissionDto, { name: 'docs' })).errors).toEqual([
      'actions',
    ]);
  });
});

describe('GrantDto', () => {
  const ROLE = '3F6C0D5E-8A39-4D58-9D2B-6A1D1F0C2B11';
  const PERM = '4f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b12';

  it('accepts absent and empty actions, lowercases the ids', async () => {
    for (const extra of [{}, { actions: [] }]) {
      const { value, errors } = await check(GrantDto, {
        roleId: ROLE,
        permissionId: PERM,
        ...extra,
      });
      expect(errors).toEqual([]);
      expect(value.roleId).toBe(ROLE.toLowerCase());
    }
  });

  it('normalises actions and rejects duplicates after normalisation', async () => {
    const ok = await check(GrantDto, {
      roleId: ROLE,
      permissionId: PERM,
      actions: [' Read '],
    });
    expect(ok.errors).toEqual([]);
    expect(ok.value.actions).toEqual(['read']);
    const dup = await check(GrantDto, {
      roleId: ROLE,
      permissionId: PERM,
      actions: ['read', 'READ'],
    });
    expect(dup.errors).toEqual(['actions']);
  });

  it('rejects non-uuid ids', async () => {
    const { errors } = await check(GrantDto, {
      roleId: 'x',
      permissionId: 5,
    });
    expect(errors.sort()).toEqual(['permissionId', 'roleId']);
  });
});

describe('UserRolesDto', () => {
  const ID = '5f6c0d5e-8a39-4d58-9d2b-6a1d1f0c2b13';
  const uuid = (i: number) =>
    `00000000-0000-4000-8000-${i.toString(16).padStart(12, '0')}`;

  it('accepts [] and lowercases the ids', async () => {
    expect((await check(UserRolesDto, { roleIds: [] })).errors).toEqual([]);
    const { value, errors } = await check(UserRolesDto, {
      roleIds: [ID.toUpperCase()],
    });
    expect(errors).toEqual([]);
    expect(value.roleIds).toEqual([ID]);
  });

  it('rejects one uuid in upper and lower case as a duplicate', async () => {
    const { errors } = await check(UserRolesDto, {
      roleIds: [ID, ID.toUpperCase()],
    });
    expect(errors).toEqual(['roleIds']);
  });

  it('accepts 64 ids, rejects 65', async () => {
    const ids = (n: number) => Array.from({ length: n }, (_, i) => uuid(i));
    expect((await check(UserRolesDto, { roleIds: ids(64) })).errors).toEqual(
      [],
    );
    expect((await check(UserRolesDto, { roleIds: ids(65) })).errors).toEqual([
      'roleIds',
    ]);
  });

  it.each([undefined, null, 'x', [42], ['not-a-uuid']])(
    'rejects roleIds %j',
    async (roleIds) => {
      expect((await check(UserRolesDto, { roleIds })).errors).toEqual([
        'roleIds',
      ]);
    },
  );
});
