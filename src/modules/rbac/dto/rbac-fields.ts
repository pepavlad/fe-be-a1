import { applyDecorators } from '@nestjs/common';
import { Transform } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  ArrayUnique,
  IsArray,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
} from 'class-validator';

import {
  ACTIONS_MAX,
  DESCRIPTION_MAX,
  NAME_PATTERN,
  ROLE_IDS_MAX,
} from '../rbac.constants';

/** Trim + lowercase; anything but a string is left for the validators to reject. */
const normaliseName = (value: unknown): unknown =>
  typeof value === 'string' ? value.trim().toLowerCase() : value;

/** Lowercases a UUID string (the database returns them lowercase); anything else is left for the validators. */
export const lowercaseId = (value: unknown): unknown =>
  typeof value === 'string' ? value.toLowerCase() : value;

/** Role / permission name: trimmed, lowercased, then `NAME_PATTERN`. */
export function NameField(): PropertyDecorator {
  return applyDecorators(
    Transform(({ value }: { value: unknown }) => normaliseName(value)),
    IsString(),
    Matches(NAME_PATTERN),
  );
}

/** Optional description: trimmed, at most `DESCRIPTION_MAX`; blank becomes `null`. */
export function DescriptionField(): PropertyDecorator {
  return applyDecorators(
    Transform(({ value }: { value: unknown }) => {
      if (typeof value !== 'string') return value;
      const trimmed = value.trim();
      return trimmed === '' ? null : trimmed;
    }),
    IsOptional(),
    IsString(),
    MaxLength(DESCRIPTION_MAX),
  );
}

/**
 * List of action names, each normalised like a name; unique after
 * normalisation, at most `ACTIONS_MAX`. Required and non-empty, unless
 * `optional`: then the field may be absent (or null) or an empty list.
 */
export function ActionListField(opts: {
  optional: boolean;
}): PropertyDecorator {
  return applyDecorators(
    Transform(({ value }: { value: unknown }) =>
      Array.isArray(value) ? value.map(normaliseName) : value,
    ),
    ...(opts.optional ? [IsOptional()] : []),
    IsArray(),
    ArrayMinSize(opts.optional ? 0 : 1),
    ArrayMaxSize(ACTIONS_MAX),
    ArrayUnique(),
    IsString({ each: true }),
    Matches(NAME_PATTERN, { each: true }),
  );
}

/** List of role ids: UUIDs, lowercased before the uniqueness check, at most `ROLE_IDS_MAX`; `[]` allowed. */
export function RoleIdListField(): PropertyDecorator {
  return applyDecorators(
    Transform(({ value }: { value: unknown }) =>
      Array.isArray(value) ? value.map(lowercaseId) : value,
    ),
    IsArray(),
    ArrayMaxSize(ROLE_IDS_MAX),
    ArrayUnique(),
    IsUUID(undefined, { each: true }),
  );
}
