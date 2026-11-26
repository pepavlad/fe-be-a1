import {
  IsOptional,
  IsUUID,
  isUUID,
  Matches,
  registerDecorator,
  ValidateBy,
  type ValidationOptions,
} from 'class-validator';

import { LoginMethod } from '../auth.constants';
import { InvalidConfirmationError } from '../auth.errors';
import type { ConfirmInput } from '../login-challenge.service';

const OTP_PATTERN = /^\d{6}$/;
/** `<attemptId>.<secret>`: the magic link fragment as the frontend received it. */
const LOGIN_TOKEN_PATTERN = /^[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/;
const UUID_VERSION = '4';

/** Property under which a wrong body shape is reported; never read from input. */
const SHAPE_PROPERTY = 'shape';

/** Splits on the first dot; `null` when the prefix is not a uuid. */
function splitToken(
  token: string,
): { attemptId: string; secret: string } | null {
  const dot = token.indexOf('.');
  if (dot < 0) return null;
  const attemptId = token.slice(0, dot);
  if (!isUUID(attemptId, UUID_VERSION)) return null;
  return { attemptId, secret: token.slice(dot + 1) };
}

/** The token's prefix must be a real uuid: the pattern alone accepts e.g. 36 dashes. */
function IsLoginToken(options?: ValidationOptions): PropertyDecorator {
  return ValidateBy(
    {
      name: 'isLoginToken',
      validator: {
        validate: (value: unknown) =>
          typeof value === 'string' &&
          LOGIN_TOKEN_PATTERN.test(value) &&
          splitToken(value) !== null,
        defaultMessage: () => 'token must be "<attemptId>.<secret>"',
      },
    },
    options,
  );
}

/**
 * Class-level rule: exactly `{attemptId, code}` or `{token}`. `null` counts as
 * absent, because `@IsOptional` lets it through the field validators.
 */
function ExactlyOneConfirmShape(): ClassDecorator {
  return (target) => {
    registerDecorator({
      name: 'exactlyOneConfirmShape',
      target,
      propertyName: SHAPE_PROPERTY,
      validator: {
        validate: (_value: unknown, args) => {
          const dto = args?.object as ConfirmLoginDto;
          const hasAttemptId = dto.attemptId != null;
          const hasCode = dto.code != null;
          return dto.token != null
            ? !hasAttemptId && !hasCode
            : hasAttemptId && hasCode;
        },
        defaultMessage: () => 'send either attemptId and code, or token',
      },
    });
  };
}

@ExactlyOneConfirmShape()
export class ConfirmLoginDto {
  @IsOptional()
  @IsUUID(UUID_VERSION)
  attemptId?: string;

  @IsOptional()
  @Matches(OTP_PATTERN)
  code?: string;

  @IsOptional()
  @IsLoginToken()
  token?: string;
}

/** Maps a validated body to the service input. */
export function toChallengeInput(dto: ConfirmLoginDto): ConfirmInput {
  if (dto.token != null) {
    const parts = splitToken(dto.token);
    if (!parts) throw new InvalidConfirmationError();
    return { ...parts, method: LoginMethod.MagicLink };
  }
  return {
    attemptId: dto.attemptId as string,
    method: LoginMethod.Otp,
    secret: dto.code as string,
  };
}
